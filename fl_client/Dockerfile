# Build context is the repo root (see docker-compose.yml) so this image
# can pull in the shared feature-schema module from data/.
FROM python:3.12-slim

WORKDIR /app
COPY fl_client/requirements.txt /app/fl_client/requirements.txt
RUN pip install --no-cache-dir -r /app/fl_client/requirements.txt

COPY data/nsl_kdd_schema.py /app/data/nsl_kdd_schema.py
COPY fl_client/ /app/fl_client/

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/', timeout=3)" || exit 1

CMD ["python", "-u", "fl_client/client.py"]
