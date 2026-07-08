#!/usr/bin/env python3
"""
Prints a PASS/FAIL report comparing:
  - the real on-disk size of each client's raw NSL-KDD partition
    (self-reported by that client as fit() metadata -- size only, never
    content -- because fl_server never mounts a client's data volume), vs
  - the real bytes Flower actually serialized and sent over the wire
    between fl_server and the fl_client containers in a single round
    (measured directly from FitRes/Parameters payload sizes in
    fl_server/server.py, not estimated).

The verdict compares raw dataset size against ONE ROUND's wire traffic
(fl_server_round_wire_bytes), not the cumulative total. Cumulative wire
bytes grow with every round by design (the same model is sent again each
round) and will eventually exceed the raw dataset size given enough
rounds -- that is not a privacy failure, it's just arithmetic. The
per-round figure is the number that actually answers "how much of my
raw data could leak per exchange", and it does not degrade as training
goes on. Cumulative bytes are still shown for transparency, since it's
what Grafana's "wire bytes transmitted" panel tracks over the run.

Both numbers come from fl_server's live Prometheus metrics, which is
exactly what Grafana's "raw data bytes avoided" panel reads too -- this
script and the dashboard show the same real numbers, just in different
places.

Run this AFTER at least one FL round has completed (run_demo.sh does
this automatically).
"""
import sys
import json
import urllib.request
import urllib.error
import urllib.parse

PROMETHEUS_URL = "http://localhost:9090"
PASS_RATIO_THRESHOLD = 5.0  # one round's wire bytes must be at least this many times smaller than raw bytes


def _query(promql: str):
    url = f"{PROMETHEUS_URL}/api/v1/query?query={urllib.parse.quote(promql)}"
    with urllib.request.urlopen(url, timeout=5) as resp:
        payload = json.load(resp)
    if payload.get("status") != "success":
        raise RuntimeError(f"prometheus query failed: {payload}")
    return payload["data"]["result"]


def _scalar(promql: str, default=0.0):
    result = _query(promql)
    if not result:
        return default
    return float(result[0]["value"][1])


def _vector(promql: str):
    """Returns {label_value: float_value} for a single-label vector query."""
    out = {}
    for series in _query(promql):
        metric = series["metric"]
        label = next((v for k, v in metric.items() if k != "__name__"), "?")
        out[label] = float(series["value"][1])
    return out


def human_bytes(n: float) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if abs(n) < 1024.0:
            return f"{n:,.1f} {unit}"
        n /= 1024.0
    return f"{n:,.1f} TB"


def main():
    try:
        raw_bytes_total = _scalar("fl_server_raw_bytes_avoided_total")
        round_wire_bytes = _scalar("fl_server_round_wire_bytes")
        cumulative_wire_bytes = _scalar("fl_server_wire_bytes_total")
        round_num = _scalar("fl_server_round")
        client_samples = _vector("fl_server_client_samples")
    except (urllib.error.URLError, OSError) as e:
        print(f"FAIL: could not reach Prometheus at {PROMETHEUS_URL} ({e})")
        print("Is the stack running? Try: docker compose up -d, then wait for FL rounds to start.")
        sys.exit(1)

    if raw_bytes_total <= 0 or round_wire_bytes <= 0:
        print("FAIL: no data yet -- run this after at least one FL round has completed.")
        print(f"  fl_server_round={round_num} raw_bytes_avoided={raw_bytes_total} round_wire_bytes={round_wire_bytes}")
        sys.exit(1)

    ratio = raw_bytes_total / round_wire_bytes

    print("=" * 72)
    print(" PRIVACY VERIFICATION: raw data on disk vs. bytes actually on the wire")
    print("=" * 72)
    print(f" FL rounds completed so far      : {int(round_num)}")
    print(f" Participating clients (by sample count reported over gRPC):")
    for cid, n in sorted(client_samples.items()):
        print(f"   - {cid:<12} {int(n):>8} local training samples (never transmitted)")
    print("-" * 72)
    print(f" Total raw dataset bytes (on-disk, per-client, never sent) : {human_bytes(raw_bytes_total)}")
    print(f" Wire bytes transmitted in the most recent round           : {human_bytes(round_wire_bytes)}")
    print(f" Cumulative wire bytes across all {int(round_num)} round(s) so far          : {human_bytes(cumulative_wire_bytes)}")
    print(f" Reduction factor (raw dataset / one round's wire traffic) : {ratio:,.1f}x")
    print("-" * 72)

    verdict = "PASS" if ratio >= PASS_RATIO_THRESHOLD else "FAIL"
    print(f" VERDICT: {verdict} "
          f"(one round's wire traffic is {ratio:,.1f}x smaller than raw data; threshold is {PASS_RATIO_THRESHOLD}x)")
    print(" Note: cumulative wire bytes grow every round by design (the model is re-sent")
    print(" each round) and will exceed the raw dataset size given enough rounds -- that")
    print(" is expected arithmetic, not a privacy failure. The per-round figure above is")
    print(" what bounds how much could leak from any single exchange.")
    print("=" * 72)
    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
