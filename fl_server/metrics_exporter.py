"""Prometheus metrics exported by fl_server, plus the shared-volume
"publish global model" helper used after every FedAvg round."""
import os
import json
import logging
from prometheus_client import Gauge, start_http_server

log = logging.getLogger("metrics_exporter")

ROUND = Gauge("fl_server_round", "Latest completed federated round")
GLOBAL_ACCURACY = Gauge("fl_server_global_accuracy", "Global model accuracy on the held-out test set")
GLOBAL_LOSS = Gauge("fl_server_global_loss", "Global model loss on the held-out test set")
CLIENT_SAMPLES = Gauge("fl_server_client_samples", "Number of local training samples reported by a client", ["client_id"])
CLIENT_LOCAL_ACCURACY = Gauge("fl_server_client_local_accuracy", "Local training accuracy reported by a client", ["client_id"])
RAW_BYTES_AVOIDED = Gauge("fl_server_raw_bytes_avoided_total", "Total raw dataset bytes across clients that never crossed the network")
WIRE_BYTES_TOTAL = Gauge("fl_server_wire_bytes_total", "Cumulative bytes actually transmitted client<->server (weights only) since training started")
ROUND_WIRE_BYTES = Gauge("fl_server_round_wire_bytes", "Bytes transmitted client<->server in the most recent round only (weights only)")


def start_metrics_server(port: int):
    start_http_server(port)
    log.info(f"Prometheus metrics on :{port}")


def publish_global_model(model, model_dir: str, round_num: int):
    """Write aggregated global weights + a small manifest to the shared
    volume. fl_client's local_inference loop polls this manifest and
    hot-reloads whenever the round number changes."""
    os.makedirs(model_dir, exist_ok=True)
    weights_file = f"global_model_round_{round_num}.weights.h5"
    model.save_weights(os.path.join(model_dir, weights_file))
    manifest = {"round": round_num, "weights_file": weights_file}
    tmp_path = os.path.join(model_dir, ".manifest.tmp")
    final_path = os.path.join(model_dir, "global_model_manifest.json")
    with open(tmp_path, "w") as f:
        json.dump(manifest, f)
    os.replace(tmp_path, final_path)  # atomic swap so readers never see a half-written file
    log.info(f"published global model round {round_num} -> {weights_file}")
