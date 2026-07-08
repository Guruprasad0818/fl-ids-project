# Build context is the repo root (see docker-compose.yml). fl_server
# reuses fl_client's model.py/data_loader.py (same architecture + feature
# pipeline must be used for aggregation and centralized evaluation).
FROM python:3.12-slim

WORKDIR /app
COPY fl_server/requirements.txt /app/fl_server/requirements.txt
RUN pip install --no-cache-dir -r /app/fl_server/requirements.txt

COPY data/nsl_kdd_schema.py /app/data/nsl_kdd_schema.py
COPY fl_client/model.py fl_client/data_loader.py /app/fl_client/
COPY fl_server/ /app/fl_server/

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/', timeout=3)" || exit 1

CMD ["python", "-u", "fl_server/server.py"]
