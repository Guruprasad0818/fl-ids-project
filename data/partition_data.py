#!/usr/bin/env python3
"""
Partition NSL-KDD's KDDTrain+ into non-IID shards, one per simulated
federated client ("department"). Real departments would not observe
identical attack mixes (e.g. a mail server sees more R2L-style abuse,
a public web tier sees more Probe/DoS), so each client gets a skewed
sample of attack categories rather than an even random split.

KDDTest+ is left intact and copied through untouched -- fl_server uses
it as the held-out set for global-model evaluation each round.
"""
import os
import sys
import csv
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import NSL_KDD_COLUMNS, label_to_category

RAW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw")
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "partitions")

# Target category mix per client (fractions of THAT client's attack rows;
# normal-traffic rows are distributed evenly). Skewed on purpose.
CLIENT_PROFILES = {
    "client-0": {"dos": 0.55, "probe": 0.30, "r2l": 0.10, "u2r": 0.05},  # "network perimeter" dept
    "client-1": {"dos": 0.15, "probe": 0.15, "r2l": 0.60, "u2r": 0.10},  # "mail/auth" dept
    "client-2": {"dos": 0.30, "probe": 0.50, "r2l": 0.15, "u2r": 0.05},  # "public web" dept
}


def load_rows(path):
    with open(path, newline="") as f:
        return list(csv.reader(f))


def _client_dir(client_id: str) -> str:
    """Each client's partition lives in its OWN subdirectory so
    docker-compose can mount it as a separate named volume that only
    that client's container can see -- fl_server never gets a
    filesystem path to any client's raw data, only to the public
    server_test split. See docker-compose.yml + README privacy notes."""
    d = os.path.join(OUT_DIR, client_id)
    os.makedirs(d, exist_ok=True)
    return d


def partition(seed: int = 7):
    os.makedirs(OUT_DIR, exist_ok=True)
    train_path = os.path.join(RAW_DIR, "KDDTrain+.txt")
    test_path = os.path.join(RAW_DIR, "KDDTest+.txt")
    if not os.path.exists(train_path):
        raise SystemExit("KDDTrain+.txt not found -- run data/download_nsl_kdd.py first")

    rng = random.Random(seed)
    rows = load_rows(train_path)
    label_idx = NSL_KDD_COLUMNS.index("label")

    buckets = {"normal": [], "dos": [], "probe": [], "r2l": [], "u2r": []}
    for row in rows:
        cat = label_to_category(row[label_idx])
        buckets[cat].append(row)
    for cat in buckets:
        rng.shuffle(buckets[cat])

    print("Source pool sizes:", {k: len(v) for k, v in buckets.items()})

    n_clients = len(CLIENT_PROFILES)
    normal_per_client = len(buckets["normal"]) // n_clients
    # attack rows per client sized so overall attack ratio stays ~20%,
    # matching the natural NSL-KDD proportion.
    attack_total_per_client = max(1, normal_per_client // 4)

    cursors = {cat: 0 for cat in buckets}
    for client_id, profile in CLIENT_PROFILES.items():
        client_rows = []
        # normal share
        start = cursors["normal"]
        end = start + normal_per_client
        client_rows += buckets["normal"][start:end]
        cursors["normal"] = end

        for cat, frac in profile.items():
            take = int(attack_total_per_client * frac)
            start = cursors[cat]
            end = min(start + take, len(buckets[cat]))
            client_rows += buckets[cat][start:end]
            cursors[cat] = end

        rng.shuffle(client_rows)
        out_path = os.path.join(_client_dir(client_id), "data.csv")
        with open(out_path, "w", newline="") as f:
            csv.writer(f).writerows(client_rows)

        cat_counts = {}
        for row in client_rows:
            cat = label_to_category(row[label_idx])
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
        print(f"{client_id}: {len(client_rows)} rows -> {out_path} | mix={cat_counts}")

    # held-out test set, copied through unmodified for server-side eval.
    # This is public benchmark data (not any department's private
    # traffic), so it's the only partition fl_server is allowed to mount.
    test_rows = load_rows(test_path)
    out_test = os.path.join(_client_dir("server_test"), "data.csv")
    with open(out_test, "w", newline="") as f:
        csv.writer(f).writerows(test_rows)
    print(f"server_test: {len(test_rows)} rows -> {out_test}")


if __name__ == "__main__":
    partition()
