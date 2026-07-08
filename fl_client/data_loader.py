"""
Loads a single federated client's non-IID NSL-KDD partition (produced by
data/partition_data.py) and turns it into (X, y) numpy arrays using the
shared encode_record() function -- the exact same encoder the live eBPF
agent path uses, so the trained model and the live scorer agree on
feature layout.
"""
import os
import sys
import csv
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import (
    NSL_KDD_COLUMNS, USED_FEATURES, encode_record, label_to_category,
    LABEL_CLASSES,
)

LABEL_INDEX = {name: i for i, name in enumerate(LABEL_CLASSES)}


def load_partition(csv_path: str):
    if not os.path.exists(csv_path):
        raise FileNotFoundError(
            f"{csv_path} not found -- run data/download_nsl_kdd.py and "
            "data/partition_data.py first"
        )
    label_col = NSL_KDD_COLUMNS.index("label")
    X, y = [], []
    with open(csv_path, newline="") as f:
        for row in csv.reader(f):
            values = {col: row[i] for i, col in enumerate(NSL_KDD_COLUMNS)}
            for f_name in ("duration", "src_bytes", "dst_bytes", "land",
                           "wrong_fragment", "urgent", "count", "srv_count",
                           "serror_rate", "srv_serror_rate", "rerror_rate",
                           "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
                           "srv_diff_host_rate", "dst_host_count",
                           "dst_host_srv_count", "dst_host_same_srv_rate",
                           "dst_host_diff_srv_rate",
                           "dst_host_same_src_port_rate",
                           "dst_host_srv_diff_host_rate",
                           "dst_host_serror_rate", "dst_host_srv_serror_rate",
                           "dst_host_rerror_rate", "dst_host_srv_rerror_rate"):
                values[f_name] = float(values[f_name])
            X.append(encode_record(values))
            y.append(LABEL_INDEX[label_to_category(values["label"])])
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int64)


def client_csv_path(client_id: str, partitions_dir: str) -> str:
    """Each client's partition lives in its own subdirectory so it can be
    mounted as a separate Docker volume that only that client's
    container sees -- see data/partition_data.py and docker-compose.yml."""
    return os.path.join(partitions_dir, client_id, "data.csv")


def load_client_data(client_id: str, partitions_dir: str, test_split: float = 0.15, seed: int = 0):
    """Returns (X_train, y_train, X_val, y_val) for one client."""
    X, y = load_partition(client_csv_path(client_id, partitions_dir))
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(X))
    split = int(len(X) * (1 - test_split))
    train_idx, val_idx = idx[:split], idx[split:]
    return X[train_idx], y[train_idx], X[val_idx], y[val_idx]


def load_server_test_set(partitions_dir: str):
    csv_path = os.path.join(partitions_dir, "server_test", "data.csv")
    return load_partition(csv_path)


if __name__ == "__main__":
    base = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "partitions")
    Xtr, ytr, Xval, yval = load_client_data("client-0", base)
    print("train:", Xtr.shape, ytr.shape, "val:", Xval.shape, yval.shape)
    print("class balance (train):", np.bincount(ytr, minlength=5))
