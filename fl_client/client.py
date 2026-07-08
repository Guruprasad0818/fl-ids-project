"""
Flower NumPyClient for one simulated department. Trains locally on its
own non-IID NSL-KDD partition -- raw data never leaves this process, only
model weight arrays cross the network to fl_server (see docker-compose.yml
for why the Flower gRPC port is the only thing opened between them).

Also starts local_inference.py's background loop, which scores this
client's live eBPF connection events with the latest global model.
"""
import os
import sys
import time
import logging
import threading

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
import flwr as fl
from prometheus_client import Gauge, start_http_server

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fl_client.model import build_model
from fl_client.data_loader import load_client_data, client_csv_path
from fl_client import local_inference

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")
log = logging.getLogger("fl_client")

CLIENT_ID = os.environ.get("CLIENT_ID", "client-0")
SERVER_ADDRESS = os.environ.get("FL_SERVER_ADDRESS", "fl_server:8080")
PARTITIONS_DIR = os.environ.get("PARTITIONS_DIR", "/data/partitions")
MODEL_DIR = os.environ.get("MODEL_DIR", "/models")
METRICS_PORT = int(os.environ.get("METRICS_PORT", "8000"))
LOCAL_EPOCHS = int(os.environ.get("LOCAL_EPOCHS", "1"))
BATCH_SIZE = int(os.environ.get("BATCH_SIZE", "64"))

LOCAL_LOSS = Gauge("fl_client_local_loss", "Latest local training loss", ["client_id"])
LOCAL_ACC = Gauge("fl_client_local_accuracy", "Latest local training accuracy", ["client_id"])
SAMPLE_COUNT = Gauge("fl_client_sample_count", "Number of local training samples", ["client_id"])
ROUND_GAUGE = Gauge("fl_client_round", "Latest FL round this client participated in", ["client_id"])


class IDSClient(fl.client.NumPyClient):
    def __init__(self, client_id: str):
        self.client_id = client_id
        self.model = build_model()
        self.X_train, self.y_train, self.X_val, self.y_val = load_client_data(client_id, PARTITIONS_DIR)
        # Real on-disk size of THIS client's raw partition. Reported as a
        # single integer alongside num_examples (which FedAvg already
        # shares by design, to weight aggregation) -- never the file
        # contents. fl_server never mounts this client's data volume at
        # all, so this self-reported size is the only way it learns how
        # much raw data stayed local; see scripts/verify_privacy.py.
        self.raw_bytes = os.path.getsize(client_csv_path(client_id, PARTITIONS_DIR))
        SAMPLE_COUNT.labels(client_id=client_id).set(len(self.X_train))
        log.info(f"[{client_id}] loaded {len(self.X_train)} train / {len(self.X_val)} val samples ({self.raw_bytes} raw bytes on disk)")

    def get_parameters(self, config):
        return self.model.get_weights()

    def fit(self, parameters, config):
        self.model.set_weights(parameters)
        history = self.model.fit(
            self.X_train, self.y_train,
            epochs=LOCAL_EPOCHS, batch_size=BATCH_SIZE, verbose=0,
        )
        loss = float(history.history["loss"][-1])
        acc = float(history.history["accuracy"][-1])
        rnd = int(config.get("server_round", 0))
        LOCAL_LOSS.labels(client_id=self.client_id).set(loss)
        LOCAL_ACC.labels(client_id=self.client_id).set(acc)
        ROUND_GAUGE.labels(client_id=self.client_id).set(rnd)
        log.info(f"[{self.client_id}] round {rnd} fit done: loss={loss:.4f} acc={acc:.4f} n={len(self.X_train)}")
        return self.model.get_weights(), len(self.X_train), {
            "loss": loss, "accuracy": acc, "client_id": self.client_id,
            "raw_bytes": self.raw_bytes,
        }

    def evaluate(self, parameters, config):
        self.model.set_weights(parameters)
        loss, acc = self.model.evaluate(self.X_val, self.y_val, verbose=0)
        rnd = int(config.get("server_round", 0))
        log.info(f"[{self.client_id}] round {rnd} eval: loss={loss:.4f} acc={acc:.4f}")
        return float(loss), len(self.X_val), {"accuracy": float(acc)}


def main():
    start_http_server(METRICS_PORT)
    log.info(f"[{CLIENT_ID}] Prometheus metrics on :{METRICS_PORT}")

    t = threading.Thread(
        target=local_inference.run, args=(CLIENT_ID, build_model), daemon=True
    )
    t.start()

    client = IDSClient(CLIENT_ID)
    max_retries = 40
    for attempt in range(max_retries):
        try:
            fl.client.start_client(server_address=SERVER_ADDRESS, client=client.to_client())
            break
        except Exception as e:
            log.warning(f"[{CLIENT_ID}] connect attempt {attempt+1}/{max_retries} failed: {e}")
            time.sleep(3)
    log.info(f"[{CLIENT_ID}] federated training finished; continuing live inference loop only")
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
