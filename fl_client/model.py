"""
Small Keras classifier shared by every fl_client and by fl_server (server
builds one instance purely to get initial/aggregated parameter shapes and
to run centralized evaluation on the held-out test set).

Architecture is deliberately tiny (Dense64 -> Dropout -> Dense32 ->
softmax) so 15 FedAvg rounds x 3 clients finishes in a few minutes on a
laptop CPU.
"""
import os
import sys

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
import tensorflow as tf
from tensorflow import keras

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import FEATURE_VECTOR_LENGTH, LABEL_CLASSES

NUM_CLASSES = len(LABEL_CLASSES)  # normal, dos, probe, r2l, u2r


def build_model(input_dim: int = FEATURE_VECTOR_LENGTH, num_classes: int = NUM_CLASSES) -> keras.Model:
    model = keras.Sequential([
        keras.layers.Input(shape=(input_dim,)),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dropout(0.2),
        keras.layers.Dense(32, activation="relu"),
        keras.layers.Dense(num_classes, activation="softmax"),
    ])
    model.compile(
        optimizer=keras.optimizers.Adam(learning_rate=0.001),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )
    return model


if __name__ == "__main__":
    m = build_model()
    m.summary()
