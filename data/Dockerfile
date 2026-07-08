# Data-init: one-shot container that downloads NSL-KDD (falling back to a
# synthetic dataset if offline) and partitions it into non-IID client
# shards on the shared "dataset" volume. Runs once per `docker compose up`;
# fl_server / fl_client wait on it via `depends_on: condition:
# service_completed_successfully`. Pure stdlib -- no ML deps needed here,
# so this image builds in seconds.
FROM python:3.12-slim

WORKDIR /app
COPY data/ /app/data/

CMD ["sh", "-c", "python data/download_nsl_kdd.py && python data/partition_data.py"]
