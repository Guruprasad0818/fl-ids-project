"""
eBPF agent entrypoint. Auto-detects real vs simulated capture mode at
startup (logged clearly, never silently wrong), normalizes whichever
backend is active into a common connection-event schema, extracts NSL-KDD
-style features with feature_extractor.FeatureWindow, and serves both
over a small HTTP API that fl_client's local_inference loop polls.

Endpoints:
  GET  /health         -> {status, mode, node_id, events_total}
  GET  /events?since=N -> {events: [...], next_cursor: N}
  POST /inject          -> feed synthetic attack events directly into the
                            pipeline (used by scripts/generate_attack_traffic.py
                            so a demo can reliably trigger detections without
                            touching any real external host)
  GET  /metrics         -> Prometheus exposition format
"""
import os
import sys
import json
import time
import shutil
import logging
import platform
import subprocess
import threading
from collections import deque

from flask import Flask, request, jsonify, Response
from prometheus_client import Counter, Gauge, CONTENT_TYPE_LATEST, generate_latest, CollectorRegistry

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ebpf_agent.feature_extractor import FeatureWindow
from ebpf_agent.simulated_capture import SimulatedCapture

logging.basicConfig(level=logging.INFO, format="%(asctime)s [ebpf_agent] %(message)s")
log = logging.getLogger("ebpf_agent")

NODE_ID = os.environ.get("NODE_ID", "client-0")
HTTP_PORT = int(os.environ.get("AGENT_HTTP_PORT", "9100"))
SIM_EVENTS_PER_SEC = float(os.environ.get("SIM_EVENTS_PER_SEC", "5"))
FORCE_MODE = os.environ.get("EBPF_FORCE_MODE", "").strip().lower()  # "real" | "simulated" | ""
RING_BUFFER_SIZE = int(os.environ.get("RING_BUFFER_SIZE", "5000"))
BPF_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bpf_programs", "trace_connections.bt")

registry = CollectorRegistry()
EVENTS_TOTAL = Counter("ebpf_agent_events_total", "Total connection events processed", ["node_id", "source"], registry=registry)
MODE_GAUGE = Gauge("ebpf_agent_mode_real", "1 if running real bpftrace capture, 0 if simulated", ["node_id"], registry=registry)

app = Flask(__name__)

_lock = threading.Lock()
_ring: deque = deque(maxlen=RING_BUFFER_SIZE)
_next_seq = 0
_feature_window = FeatureWindow()
_start_time = time.time()
_mode = "unknown"


def detect_mode() -> str:
    """Real bpftrace mode requires: Linux, bpftrace installed, BTF
    available, and sufficient privileges to attach kprobes/tracepoints.
    Any missing precondition -> simulated fallback (which must ALWAYS work)."""
    if FORCE_MODE in ("real", "simulated"):
        log.info(f"EBPF_FORCE_MODE={FORCE_MODE} set, skipping auto-detection")
        return FORCE_MODE

    if platform.system() != "Linux":
        log.info(f"platform={platform.system()} (not Linux) -> simulated mode")
        return "simulated"

    if shutil.which("bpftrace") is None:
        log.info("bpftrace binary not found on PATH -> simulated mode")
        return "simulated"

    if not os.path.exists("/sys/kernel/btf/vmlinux"):
        log.info("/sys/kernel/btf/vmlinux missing (no BTF support) -> simulated mode")
        return "simulated"

    if os.geteuid() != 0:
        log.info(f"running as uid={os.geteuid()} (not root) -> simulated mode")
        return "simulated"

    log.info("Linux + bpftrace + BTF + root all present -> REAL bpftrace capture mode")
    return "real"


def _record_event(raw_event: dict, source: str):
    global _next_seq
    features = _feature_window.extract(raw_event)
    with _lock:
        seq = _next_seq
        _next_seq += 1
        _ring.append({"seq": seq, "raw": raw_event, "features": features})
    EVENTS_TOTAL.labels(node_id=NODE_ID, source=source).inc()


def _real_capture_loop():
    """Runs bpftrace and streams its output into the event pipeline.
    Returns normally if bpftrace exits (crash, unsupported kernel
    feature, revoked privilege, etc.) so the caller can fall back to
    simulated capture -- passing static preconditions at startup
    (detect_mode) does not guarantee bpftrace actually succeeds at
    attaching its probes, so this fallback is not optional."""
    log.info(f"launching bpftrace: {BPF_SCRIPT}")
    proc = subprocess.Popen(
        ["bpftrace", BPF_SCRIPT],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    for line in proc.stdout:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "__bpf_status" in event:
            log.info(f"bpftrace: {event['__bpf_status']}")
            continue
        event["timestamp"] = time.time()
        _record_event(event, source="real")
    stderr_output = proc.stderr.read().strip()
    proc.wait()
    log.warning(
        f"bpftrace process exited (code={proc.returncode}) -- "
        f"stderr: {stderr_output or '<empty>'}"
    )


def _simulated_capture_loop():
    node_ip = f"10.42.0.{['client-0', 'client-1', 'client-2'].index(NODE_ID) + 10}" if NODE_ID in ("client-0", "client-1", "client-2") else "10.42.0.99"
    gen = SimulatedCapture(node_ip=node_ip, events_per_sec=SIM_EVENTS_PER_SEC)
    log.info(f"simulated capture running: node_ip={node_ip} rate={SIM_EVENTS_PER_SEC}/s")
    last = time.time()
    while True:
        time.sleep(0.5)
        now = time.time()
        for event in gen.next_batch(now - last):
            _record_event(event, source="simulated")
        last = now


@app.route("/health")
def health():
    with _lock:
        n = len(_ring)
    return jsonify({
        "status": "ok",
        "mode": _mode,
        "node_id": NODE_ID,
        "uptime_sec": round(time.time() - _start_time, 1),
        "events_buffered": n,
        "events_total_seq": _next_seq,
    })


@app.route("/events")
def events():
    since = int(request.args.get("since", 0))
    with _lock:
        batch = [e for e in _ring if e["seq"] >= since]
    next_cursor = batch[-1]["seq"] + 1 if batch else since
    return jsonify({"events": batch, "next_cursor": next_cursor})


@app.route("/inject", methods=["POST"])
def inject():
    """Accepts a JSON list of raw connection events (same schema as
    simulated_capture output) and feeds them through the SAME feature
    extraction path as normal traffic. Used by
    scripts/generate_attack_traffic.py to reliably light up detections
    during a live demo without touching any real external host."""
    payload = request.get_json(force=True, silent=True) or {}
    injected_events = payload.get("events", [])
    for event in injected_events:
        event.setdefault("timestamp", time.time())
        _record_event(event, source="injected")
    return jsonify({"accepted": len(injected_events)})


@app.route("/metrics")
def metrics():
    return Response(generate_latest(registry), mimetype=CONTENT_TYPE_LATEST)


def _capture_supervisor():
    """Runs real capture if selected; if it ever exits (bpftrace crashed
    or was never actually able to attach despite passing the static
    preconditions), falls back to simulated capture so the agent keeps
    producing events either way -- simulated mode must ALWAYS work."""
    global _mode
    if _mode == "real":
        _real_capture_loop()
        log.warning("falling back to SIMULATED capture after real capture stopped")
        _mode = "simulated"
        MODE_GAUGE.labels(node_id=NODE_ID).set(0)
    _simulated_capture_loop()


def main():
    global _mode
    _mode = detect_mode()
    MODE_GAUGE.labels(node_id=NODE_ID).set(1 if _mode == "real" else 0)
    log.info(f"=== ebpf_agent starting: node_id={NODE_ID} mode={_mode.upper()} ===")

    t = threading.Thread(target=_capture_supervisor, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=HTTP_PORT, threaded=True)


if __name__ == "__main__":
    main()
