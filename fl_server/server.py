"""
Flower FedAvg server. Aggregates client weight updates over
FL_ROUNDS rounds (default 15), runs centralized evaluation on the
held-out NSL-KDD test partition after each round, saves the aggregated
global model to a shared volume, and exports Prometheus metrics.

Every byte-count metric here is a real measurement: wire bytes are the
actual serialized-parameter payload sizes Flower sent/received, and raw
dataset bytes are each client's own os.path.getsize() of its partition,
self-reported as fit() metadata (size only, never content) -- fl_server
never mounts a client's data volume, only the public server_test split.
See scripts/verify_privacy.py for the standalone PASS/FAIL report built
from these same numbers.
"""
import os
import sys
import json
import logging

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
import flwr as fl
from flwr.server.strategy import FedAvg
from flwr.common import ndarrays_to_parameters, parameters_to_ndarrays

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fl_client.model import build_model
from fl_client.data_loader import load_server_test_set
from fl_server import metrics_exporter as mx

logging.basicConfig(level=logging.INFO, format="%(asctime)s [fl_server] %(message)s")
log = logging.getLogger("fl_server")

NUM_ROUNDS = int(os.environ.get("FL_ROUNDS", "15"))
NUM_CLIENTS = int(os.environ.get("NUM_CLIENTS", "3"))
MIN_FIT_CLIENTS = int(os.environ.get("MIN_FIT_CLIENTS", str(NUM_CLIENTS)))
SERVER_PORT = os.environ.get("FL_SERVER_PORT", "8080")
MODEL_DIR = os.environ.get("MODEL_DIR", "/models")
PARTITIONS_DIR = os.environ.get("PARTITIONS_DIR", "/data/partitions")
METRICS_PORT = int(os.environ.get("METRICS_PORT", "8000"))

_eval_model = build_model()
X_test, y_test = load_server_test_set(PARTITIONS_DIR)
log.info(f"loaded held-out test set: {X_test.shape}")

def _parameters_nbytes(parameters) -> int:
    return sum(len(t) for t in parameters.tensors)


def evaluate_fn(server_round, parameters, config):
    _eval_model.set_weights(parameters)
    loss, acc = _eval_model.evaluate(X_test, y_test, verbose=0)
    mx.GLOBAL_ACCURACY.set(float(acc))
    mx.GLOBAL_LOSS.set(float(loss))
    log.info(f"round {server_round} GLOBAL eval: loss={loss:.4f} accuracy={acc:.4f}")
    return float(loss), {"accuracy": float(acc)}


def fit_config(server_round: int):
    return {"server_round": server_round}


def eval_config(server_round: int):
    return {"server_round": server_round}


class SavingFedAvg(FedAvg):
    """FedAvg that additionally: saves the aggregated model after every
    round, tracks real per-client sample/accuracy metrics, and measures
    the actual serialized-parameter byte counts crossing the wire."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cumulative_wire_bytes = 0
        self.client_raw_bytes = {}  # client_id -> self-reported partition size (metadata only)

    def aggregate_fit(self, server_round, results, failures):
        aggregated_parameters, aggregated_metrics = super().aggregate_fit(server_round, results, failures)

        # --- real wire-byte accounting ---
        downlink_size = _parameters_nbytes(self._last_sent_parameters) if hasattr(self, "_last_sent_parameters") else 0
        uplink_size = sum(_parameters_nbytes(fit_res.parameters) for _, fit_res in results)
        round_wire_bytes = downlink_size * len(results) + uplink_size
        self.cumulative_wire_bytes += round_wire_bytes
        mx.WIRE_BYTES_TOTAL.set(self.cumulative_wire_bytes)
        mx.ROUND_WIRE_BYTES.set(round_wire_bytes)

        # --- per-client sample counts / local accuracy / raw size (real, from FitRes.metrics) ---
        for _, fit_res in results:
            cid = fit_res.metrics.get("client_id", "unknown")
            mx.CLIENT_SAMPLES.labels(client_id=cid).set(fit_res.num_examples)
            if "accuracy" in fit_res.metrics:
                mx.CLIENT_LOCAL_ACCURACY.labels(client_id=cid).set(fit_res.metrics["accuracy"])
            if "raw_bytes" in fit_res.metrics:
                self.client_raw_bytes[cid] = fit_res.metrics["raw_bytes"]
        mx.RAW_BYTES_AVOIDED.set(sum(self.client_raw_bytes.values()))

        if aggregated_parameters is not None:
            ndarrays = parameters_to_ndarrays(aggregated_parameters)
            _eval_model.set_weights(ndarrays)
            mx.publish_global_model(_eval_model, MODEL_DIR, server_round)

        mx.ROUND.set(server_round)
        log.info(
            f"round {server_round} aggregate_fit: {len(results)} clients, "
            f"round_wire_bytes={round_wire_bytes}, cumulative_wire_bytes={self.cumulative_wire_bytes}"
        )
        self._write_stats_snapshot(server_round, round_wire_bytes)
        return aggregated_parameters, aggregated_metrics

    def configure_fit(self, server_round, parameters, client_manager):
        instructions = super().configure_fit(server_round, parameters, client_manager)
        self._last_sent_parameters = parameters
        return instructions

    def _write_stats_snapshot(self, server_round: int, round_wire_bytes: int):
        """Dump the same numbers used for Prometheus to a JSON file on the
        shared volume, so scripts/verify_privacy.py has a stable,
        scrape-timing-independent source of truth."""
        snapshot = {
            "round": server_round,
            "cumulative_wire_bytes": self.cumulative_wire_bytes,
            "round_wire_bytes": round_wire_bytes,
            "raw_dataset_bytes": sum(self.client_raw_bytes.values()),
            "client_raw_bytes": dict(self.client_raw_bytes),
        }
        tmp = os.path.join(MODEL_DIR, ".privacy_stats.tmp")
        with open(tmp, "w") as f:
            json.dump(snapshot, f)
        os.replace(tmp, os.path.join(MODEL_DIR, "privacy_stats.json"))


def main():
    mx.start_metrics_server(METRICS_PORT)
    strategy = SavingFedAvg(
        fraction_fit=1.0,
        fraction_evaluate=1.0,
        min_fit_clients=MIN_FIT_CLIENTS,
        min_evaluate_clients=MIN_FIT_CLIENTS,
        min_available_clients=NUM_CLIENTS,
        evaluate_fn=evaluate_fn,
        on_fit_config_fn=fit_config,
        on_evaluate_config_fn=eval_config,
        initial_parameters=ndarrays_to_parameters(build_model().get_weights()),
    )
    log.info(f"starting Flower server on 0.0.0.0:{SERVER_PORT} for {NUM_ROUNDS} rounds, {NUM_CLIENTS} clients")
    fl.server.start_server(
        server_address=f"0.0.0.0:{SERVER_PORT}",
        config=fl.server.ServerConfig(num_rounds=NUM_ROUNDS),
        strategy=strategy,
    )
    log.info("federated training complete")
    while True:
        import time
        time.sleep(3600)


if __name__ == "__main__":
    main()
