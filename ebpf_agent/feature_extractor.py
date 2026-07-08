"""
Turns a stream of normalized connection events (real bpftrace capture or
simulated_capture.py -- same shape either way) into NSL-KDD-style
Basic + Traffic + Host-traffic feature dicts, using the SAME encoding
contract (data/nsl_kdd_schema.py) the offline training pipeline uses.

This is what makes the live demo genuinely run the federated-trained
model: the feature vector produced here has identical width/order to
the one produced from KDDTrain+.txt rows.

Traffic-window semantics (best-effort reconstruction of NSL-KDD's
original definitions from raw connection metadata only -- see README
"Dataset" section for the full mapping and its limitations):
  - "traffic" features: a 2-second sliding window of prior connections
    to the same destination host (and, for *_srv_* variants, restricted
    to the same service).
  - "host" features: the last 100 connections observed to the same
    destination host, regardless of when they occurred.
"""
import sys
import os
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import IP_PROTO_TO_NAME, PORT_TO_SERVICE, DEFAULT_SERVICE

SYN_ERROR_FLAGS = {"S0", "RSTOS0"}
REJECT_FLAGS = {"REJ", "RSTR", "RSTO"}

HOST_WINDOW_SIZE = 100
TRAFFIC_WINDOW_SEC = 2.0
_MAX_TRACKED_PER_KEY = 300  # generous upper bound so the 2s window never truncates under load


def port_to_service(port: int) -> str:
    return PORT_TO_SERVICE.get(port, DEFAULT_SERVICE)


class _ConnRecord:
    __slots__ = ("ts", "service", "flag", "src_port", "dst_ip")

    def __init__(self, ts, service, flag, src_port, dst_ip):
        self.ts = ts
        self.service = service
        self.flag = flag
        self.src_port = src_port
        self.dst_ip = dst_ip


class FeatureWindow:
    """Stateful, per-agent connection tracker. One instance per node
    (each fl_client's paired ebpf_agent runs exactly one of these)."""

    def __init__(self):
        self._by_dst_host: dict = {}   # dst_ip -> deque[_ConnRecord]
        self._by_service: dict = {}    # service -> deque[_ConnRecord]

    def extract(self, event: dict) -> dict:
        """event: normalized connection event (see simulated_capture.py
        docstring for schema). Returns a dict of {feature_name: raw_value}
        covering USED_FEATURES, ready for data.nsl_kdd_schema.encode_record()."""
        ts = event["timestamp"]
        dst_ip = event["dst_ip"]
        dst_port = event["dst_port"]
        service = port_to_service(dst_port)
        flag = event.get("flag", "SF")
        protocol_type = event.get("protocol", "tcp")
        src_port = event["src_port"]

        host_deque = self._by_dst_host.setdefault(dst_ip, deque(maxlen=_MAX_TRACKED_PER_KEY))
        srv_deque = self._by_service.setdefault(service, deque(maxlen=_MAX_TRACKED_PER_KEY))

        # --- 2-second traffic window (same destination host) ---
        time_conns = [c for c in host_deque if ts - c.ts <= TRAFFIC_WINDOW_SEC]
        count = len(time_conns) + 1
        same_srv = [c for c in time_conns if c.service == service]
        srv_count = len(same_srv) + 1

        def _rate(items, flagset, include_current):
            n = len(items) + (1 if include_current else 0)
            hits = sum(1 for c in items if c.flag in flagset) + (1 if include_current and flag in flagset else 0)
            return hits / n if n else 0.0

        serror_rate = _rate(time_conns, SYN_ERROR_FLAGS, True)
        srv_serror_rate = _rate(same_srv, SYN_ERROR_FLAGS, True)
        rerror_rate = _rate(time_conns, REJECT_FLAGS, True)
        srv_rerror_rate = _rate(same_srv, REJECT_FLAGS, True)
        same_srv_rate = srv_count / count if count else 0.0
        diff_srv_rate = 1.0 - same_srv_rate

        # srv_diff_host_rate: of connections to the same SERVICE in the
        # past 2s (regardless of destination), what fraction went to a
        # DIFFERENT host than this one? (proxy for horizontal port scans)
        time_conns_srv = [c for c in srv_deque if ts - c.ts <= TRAFFIC_WINDOW_SEC]
        srv_total = len(time_conns_srv) + 1
        srv_diff_host = sum(1 for c in time_conns_srv if c.dst_ip != dst_ip)
        srv_diff_host_rate = srv_diff_host / srv_total if srv_total else 0.0

        # --- host-traffic window: last 100 connections to this dst host ---
        host_window = list(host_deque)[-(HOST_WINDOW_SIZE - 1):]
        dst_host_count = len(host_window) + 1
        same_srv_host = [c for c in host_window if c.service == service]
        dst_host_srv_count = len(same_srv_host) + 1
        dst_host_same_srv_rate = dst_host_srv_count / dst_host_count
        dst_host_diff_srv_rate = 1.0 - dst_host_same_srv_rate
        same_port = sum(1 for c in host_window if c.src_port == src_port) + 1
        dst_host_same_src_port_rate = same_port / dst_host_count
        dst_host_serror_rate = _rate(host_window, SYN_ERROR_FLAGS, True)
        dst_host_srv_serror_rate = _rate(same_srv_host, SYN_ERROR_FLAGS, True)
        dst_host_rerror_rate = _rate(host_window, REJECT_FLAGS, True)
        dst_host_srv_rerror_rate = _rate(same_srv_host, REJECT_FLAGS, True)

        # dst_host_srv_diff_host_rate: last 100 connections to the same
        # SERVICE (regardless of host), fraction directed elsewhere.
        srv_window = list(srv_deque)[-(HOST_WINDOW_SIZE - 1):]
        srv_window_total = len(srv_window) + 1
        dst_host_srv_diff_host = sum(1 for c in srv_window if c.dst_ip != dst_ip)
        dst_host_srv_diff_host_rate = dst_host_srv_diff_host / srv_window_total if srv_window_total else 0.0

        features = {
            "duration": event.get("duration_ms", 0) / 1000.0,
            "protocol_type": protocol_type,
            "service": service,
            "flag": flag,
            "src_bytes": event.get("bytes_sent", 0),
            "dst_bytes": event.get("bytes_recv", 0),
            "land": 1 if (event["src_ip"] == dst_ip and src_port == dst_port) else 0,
            "wrong_fragment": 0,  # not observable without deep packet/fragment inspection
            "urgent": 0,          # not observable at this layer -- documented simplification
            "count": count,
            "srv_count": srv_count,
            "serror_rate": serror_rate,
            "srv_serror_rate": srv_serror_rate,
            "rerror_rate": rerror_rate,
            "srv_rerror_rate": srv_rerror_rate,
            "same_srv_rate": same_srv_rate,
            "diff_srv_rate": diff_srv_rate,
            "srv_diff_host_rate": srv_diff_host_rate,
            "dst_host_count": dst_host_count,
            "dst_host_srv_count": dst_host_srv_count,
            "dst_host_same_srv_rate": dst_host_same_srv_rate,
            "dst_host_diff_srv_rate": dst_host_diff_srv_rate,
            "dst_host_same_src_port_rate": dst_host_same_src_port_rate,
            "dst_host_srv_diff_host_rate": dst_host_srv_diff_host_rate,
            "dst_host_serror_rate": dst_host_serror_rate,
            "dst_host_srv_serror_rate": dst_host_srv_serror_rate,
            "dst_host_rerror_rate": dst_host_rerror_rate,
            "dst_host_srv_rerror_rate": dst_host_srv_rerror_rate,
        }

        # record AFTER computing so the current event doesn't see itself
        # as prior history
        rec = _ConnRecord(ts, service, flag, src_port, dst_ip)
        host_deque.append(rec)
        srv_deque.append(rec)

        return features
