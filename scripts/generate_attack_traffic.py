#!/usr/bin/env python3
"""
Crafts simple, entirely local & synthetic attack-shaped connection event
bursts and POSTs them to each ebpf_agent's /inject endpoint -- straight
into the agent's own in-memory event stream. Nothing here ever touches a
real external host; it exists purely to make the live-detection panels
in Grafana (and the fl_client detection logs) light up reliably during a
demo, on cue, instead of waiting on the low background rate of
incidental attack-shaped traffic simulated_capture.py already produces.

Patterns:
  - "dos"   : high-rate connection burst to one host:port from this node
  - "probe" : port scan -- one src hitting many sequential ports on a
              handful of hosts
  - "r2l"   : repeated authentication failures against ssh/ftp/telnet
"""
import sys
import time
import random
import argparse
import urllib.request
import urllib.error
import json

AGENT_URLS = {
    "client-0": "http://localhost:19200",
    "client-1": "http://localhost:19201",
    "client-2": "http://localhost:19202",
}


def _post_events(agent_url: str, events: list):
    body = json.dumps({"events": events}).encode()
    req = urllib.request.Request(
        f"{agent_url}/inject", data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.load(resp)


def _dos_burst(rng, node_ip, target_ip, target_port, n=60):
    return [{
        "timestamp": time.time(), "src_ip": node_ip, "dst_ip": target_ip,
        "src_port": rng.randint(1024, 65535), "dst_port": target_port,
        "protocol": "tcp", "process_name": "hping3",
        "bytes_sent": rng.randint(0, 10), "bytes_recv": 0,
        "duration_ms": rng.randint(0, 2), "flag": "S0",
    } for _ in range(n)]


def _probe_burst(rng, node_ip, target_ips, n=80):
    events = []
    for _ in range(n):
        events.append({
            "timestamp": time.time(), "src_ip": node_ip,
            "dst_ip": rng.choice(target_ips),
            "src_port": rng.randint(1024, 65535), "dst_port": rng.randint(1, 1024),
            "protocol": "tcp", "process_name": "nmap",
            "bytes_sent": rng.randint(0, 20), "bytes_recv": 0,
            "duration_ms": rng.randint(0, 5), "flag": rng.choice(["REJ", "S0"]),
        })
    return events


def _r2l_burst(rng, node_ip, target_ip, n=25):
    return [{
        "timestamp": time.time(), "src_ip": node_ip, "dst_ip": target_ip,
        "src_port": rng.randint(1024, 65535), "dst_port": rng.choice([21, 22, 23]),
        "protocol": "tcp", "process_name": "hydra",
        "bytes_sent": rng.randint(20, 100), "bytes_recv": rng.randint(10, 40),
        "duration_ms": rng.randint(50, 300), "flag": "REJ",
    } for _ in range(n)]


def run(pattern: str, client_id: str, repeat: int, delay: float):
    rng = random.Random()
    agent_url = AGENT_URLS[client_id]
    node_ip = f"10.42.0.{['client-0', 'client-1', 'client-2'].index(client_id) + 10}"

    for i in range(repeat):
        if pattern == "dos":
            target = f"10.42.{rng.randint(0,5)}.{rng.randint(2,254)}"
            events = _dos_burst(rng, node_ip, target, rng.choice([80, 443, 22]))
        elif pattern == "probe":
            targets = [f"10.42.{rng.randint(0,5)}.{rng.randint(2,254)}" for _ in range(5)]
            events = _probe_burst(rng, node_ip, targets)
        elif pattern == "r2l":
            target = f"10.42.{rng.randint(0,5)}.{rng.randint(2,254)}"
            events = _r2l_burst(rng, node_ip, target)
        else:
            raise ValueError(f"unknown pattern {pattern}")

        try:
            result = _post_events(agent_url, events)
            print(f"[{client_id}] injected {len(events)} {pattern} events (round {i+1}/{repeat}) -> {result}")
        except (urllib.error.URLError, OSError) as e:
            print(f"[{client_id}] FAILED to reach {agent_url}: {e}", file=sys.stderr)
            print("Is docker compose running? ebpf_agent ports must be published for this "
                  "host script to reach them -- see docker-compose.override.yml or run inside the network.")
            sys.exit(1)
        time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", choices=["dos", "probe", "r2l", "all"], default="all")
    parser.add_argument("--client", choices=list(AGENT_URLS) + ["all"], default="all")
    parser.add_argument("--repeat", type=int, default=3, help="bursts per pattern")
    parser.add_argument("--delay", type=float, default=2.0, help="seconds between bursts")
    args = parser.parse_args()

    patterns = ["dos", "probe", "r2l"] if args.pattern == "all" else [args.pattern]
    clients = list(AGENT_URLS) if args.client == "all" else [args.client]

    for client_id in clients:
        for pattern in patterns:
            run(pattern, client_id, args.repeat, args.delay)


if __name__ == "__main__":
    main()
