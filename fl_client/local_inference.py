"""
Background live-inference loop for one fl_client.

Polls this client's paired ebpf_agent sidecar for newly observed
connection events, extracts the shared NSL-KDD feature vector, scores it
with the latest federated global model (hot-reloaded from the shared
volume fl_server writes to after every round), and exports Prometheus
counters + structured log lines for any flagged intrusion.

Kept separate from client.py so the Flower training client and the
live-scoring loop are independently testable.
"""
import os
import sys
import json
import time
import logging

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
import numpy as np
import requests
from prometheus_client import Counter, Gauge

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import encode_record, LABEL_CLASSES

log = logging.getLogger("local_inference")

MODEL_DIR = os.environ.get("MODEL_DIR", "/models")
AGENT_URL = os.environ.get("EBPF_AGENT_URL", "http://ebpf_agent:9100")
POLL_INTERVAL_SEC = float(os.environ.get("INFERENCE_POLL_INTERVAL", "2"))

DETECTIONS = Counter("fl_client_detections_total", "Flagged intrusions detected live", ["client_id", "category"])
EVENTS_SCORED = Counter("fl_client_events_scored_total", "Live connection events scored", ["client_id"])
GLOBAL_MODEL_VERSION = Gauge("fl_client_global_model_version", "Round number of the currently loaded global model", ["client_id"])


def load_global_model_if_newer(model, loaded_round: int) -> int:
    """Reload aggregated global weights from the shared volume if a newer
    round has been published. Returns the round now loaded (unchanged if
    no newer manifest was found)."""
    manifest_path = os.path.join(MODEL_DIR, "global_model_manifest.json")
    if not os.path.exists(manifest_path):
        return loaded_round
    try:
        with open(manifest_path) as f:
            manifest = json.load(f)
        new_round = manifest.get("round", -1)
        if new_round == loaded_round:
            return loaded_round
        weights_path = os.path.join(MODEL_DIR, manifest["weights_file"])
        if os.path.exists(weights_path):
            model.load_weights(weights_path)
            return new_round
    except Exception as e:
        log.warning(f"failed loading global model: {e}")
    return loaded_round


def run(client_id: str, model_factory):
    """model_factory() -> a freshly-built, uncompiled-or-compiled Keras
    model matching the training architecture (build_model)."""
    model = model_factory()
    loaded_round = -1
    cursor = 0
    log.info(f"[{client_id}] live inference loop starting, polling {AGENT_URL}")
    while True:
        try:
            new_round = load_global_model_if_newer(model, loaded_round)
            if new_round != loaded_round:
                loaded_round = new_round
                GLOBAL_MODEL_VERSION.labels(client_id=client_id).set(loaded_round)
                log.info(f"[{client_id}] loaded global model from round {loaded_round}")

            resp = requests.get(f"{AGENT_URL}/events", params={"since": cursor}, timeout=5)
            resp.raise_for_status()
            payload = resp.json()
            events = payload.get("events", [])
            cursor = payload.get("next_cursor", cursor)

            if events and loaded_round >= 0:
                vectors = np.array([encode_record(e["features"]) for e in events], dtype=np.float32)
                preds = model.predict(vectors, verbose=0)
                pred_idx = np.argmax(preds, axis=1)
                EVENTS_SCORED.labels(client_id=client_id).inc(len(events))
                for ev, idx, conf in zip(events, pred_idx, preds.max(axis=1)):
                    category = LABEL_CLASSES[idx]
                    if category != "normal":
                        DETECTIONS.labels(client_id=client_id, category=category).inc()
                        raw = ev["raw"]
                        log.warning(
                            f"[{client_id}] INTRUSION DETECTED category={category} "
                            f"confidence={conf:.2f} src={raw['src_ip']}:{raw['src_port']} "
                            f"-> dst={raw['dst_ip']}:{raw['dst_port']} proc={raw['process_name']}"
                        )
        except requests.RequestException as e:
            log.debug(f"[{client_id}] agent poll failed (will retry): {e}")
        except Exception as e:
            log.warning(f"[{client_id}] live inference error: {e}")
        time.sleep(POLL_INTERVAL_SEC)
