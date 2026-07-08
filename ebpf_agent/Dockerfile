# Build context is the repo root (see docker-compose.yml).
#
# bpftrace is installed so that on a Linux host with BTF support and the
# `privileged: true` flag set in docker-compose.yml, this container CAN
# run real kernel tracing (agent.py auto-detects at startup and falls
# back to simulated_capture.py if any precondition is missing -- e.g.
# Docker Desktop on Mac/Windows, which runs its own lightweight Linux VM
# without exposing host BTF/kprobes to containers).
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends bpftrace \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY ebpf_agent/requirements.txt /app/ebpf_agent/requirements.txt
RUN pip install --no-cache-dir -r /app/ebpf_agent/requirements.txt

COPY data/nsl_kdd_schema.py /app/data/nsl_kdd_schema.py
COPY ebpf_agent/ /app/ebpf_agent/

EXPOSE 9100

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:9100/health', timeout=3)" || exit 1

CMD ["python", "-u", "ebpf_agent/agent.py"]
