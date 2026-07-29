# eBPF-Powered Federated Learning Intrusion Detection System with Privacy-Preserving Threat Intelligence

Three simulated "department" nodes each run kernel-level (or simulated) telemetry
collection plus a local ML intrusion classifier trained on NSL-KDD. Only model
**weights** are shared with a central Flower aggregator — raw connection telemetry
never leaves a node. This demonstrates collective threat detection across
organizational boundaries without centralizing sensitive traffic data, which is the
practical requirement GDPR-style data-sovereignty rules impose on any real
cross-department/cross-organization intrusion-detection collaboration.

## Architecture

```mermaid
flowchart TB
    subgraph Dept0["Department 0 (client-0)"]
        A0[ebpf_agent_0<br/>real bpftrace OR simulated] -->|"local features only"| C0[fl_client_0<br/>Keras IDS model]
        D0[(client-0 partition<br/>own volume)] --> C0
    end
    subgraph Dept1["Department 1 (client-1)"]
        A1[ebpf_agent_1] --> C1[fl_client_1]
        D1[(client-1 partition<br/>own volume)] --> C1
    end
    subgraph Dept2["Department 2 (client-2)"]
        A2[ebpf_agent_2] --> C2[fl_client_2]
        D2[(client-2 partition<br/>own volume)] --> C2
    end

    C0 <-->|"model weights ONLY<br/>(Flower gRPC :8080)"| S[fl_server<br/>FedAvg aggregator]
    C1 <-->|weights only| S
    C2 <-->|weights only| S
    ST[(server_test partition<br/>public benchmark split)] --> S
    S -->|"aggregated global model<br/>(shared volume)"| C0
    S -->|aggregated global model| C1
    S -->|aggregated global model| C2

    C0 -.metrics.-> P[Prometheus]
    C1 -.metrics.-> P
    C2 -.metrics.-> P
    A0 -.metrics.-> P
    A1 -.metrics.-> P
    A2 -.metrics.-> P
    S -.metrics.-> P
    P --> G[Grafana]

    style D0 fill:#2b2b40,color:#fff
    style D1 fill:#2b2b40,color:#fff
    style D2 fill:#2b2b40,color:#fff
    style ST fill:#2b2b40,color:#fff
```

**The privacy proof is structural, not just a design intention.** `fl_server`'s
container/pod mounts only the public `server_test` split; it has no volume, mount,
or network path to any client's raw partition (see `docker-compose.yml` and
`k8s/fl-server.yaml`). The only thing connecting `fl_server` to the `fl_client_*`
containers is the Flower gRPC port, carrying serialized model weight arrays. Each
client's own on-disk dataset size is disclosed to the server only as a single
self-reported integer (metadata, like the sample counts FedAvg already requires for
weighting) — never file content. `scripts/verify_privacy.py` measures this for real
and prints a PASS/FAIL table.

## Folder structure

```
fl-ids-project/
├── README.md
├── docker-compose.yml
├── .env.example
├── ebpf_agent/          kernel telemetry (real bpftrace / simulated fallback)
├── fl_client/           Flower client + local Keras model + live inference
├── fl_server/           Flower FedAvg server + metrics
├── dashboard/           Prometheus + Grafana provisioning
├── data/                NSL-KDD download/partition + shared feature schema
├── k8s/                 Kubernetes mirror of the compose topology
└── scripts/             demo launcher, attack-traffic generator, privacy audit
```

## Quick start

**Prerequisites:** Docker Desktop (or Docker Engine + Compose v2) on Windows, Mac,
or Linux. No GPU, no Python install, no manual dataset download needed — everything
happens inside containers.

```bash
git clone <this repo>
cd fl-ids-project
cp .env.example .env      # optional -- defaults work out of the box
docker compose up --build
```

Or use the guided launcher, which also waits for health and prints URLs:

```bash
bash scripts/run_demo.sh
```

What happens, in order:
1. `data_init` downloads NSL-KDD (falls back to synthetic data if offline — see
   [Dataset](#dataset) below) and writes non-IID per-client partitions to isolated
   volumes.
2. `fl_server` starts the Flower FedAvg server and waits for 3 clients.
3. `fl_client_0/1/2` each load their own partition, connect to `fl_server`, and
   train for `FL_ROUNDS` rounds (default 15, a few minutes on a laptop CPU).
4. Each `fl_client` also starts a background loop scoring its paired
   `ebpf_agent`'s live connection stream with the latest global model.
5. Prometheus scrapes everything every 5s; Grafana (auto-provisioned, zero
   click-ops) visualizes it.

Then:
```bash
python scripts/generate_attack_traffic.py   # inject synthetic DoS/probe/R2L bursts
python scripts/verify_privacy.py            # print the raw-vs-wire bytes PASS/FAIL table
```

Open **Grafana: http://localhost:3000** (anonymous access is enabled — no login
needed; falls back to `admin`/`admin`) and **Prometheus: http://localhost:9090**.
Grafana auto-provisions two dashboards:
- **FL-IDS Overview** — 11 panels, the full technical view (per-round metrics,
  per-client breakdowns, wire-byte accounting) for answering detailed questions.
- **FL-IDS Presentation View** — 6 large panels (big Stat tiles, oversized fonts)
  meant to be read from across a room during a live demo; see
  `dashboard/grafana/dashboards/fl_ids_presentation.json`. One caveat: its
  "Current FL Round" panel's `/ 15` suffix is a fixed label matching the default
  `FL_ROUNDS=15` — if you change that env var, edit the panel's `unit` field to match.

> If port 3000 or 9090 is already used by something else on your machine, copy
> `.env.example` to `.env` and change `GRAFANA_PORT`/`PROMETHEUS_PORT` before
> starting the stack.

## Dataset

Uses **NSL-KDD**. `data/download_nsl_kdd.py` tries, in order:
1. `https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt` (+ `KDDTest+.txt`)
2. `https://github.com/jmnwong/NSL-KDD-Dataset/raw/refs/heads/master/KDDTrain+.txt` (+ `KDDTest+.txt`)

If both are unreachable (offline / blocked network), it **automatically generates a
synthetic dataset** matching NSL-KDD's 43-column schema, realistic value ranges, and
a ~20% attack ratio spread across DoS/Probe/R2L/U2R — the pipeline never hard-fails
for lack of network access. This was verified to trigger correctly by temporarily
pointing the URLs at an unreachable host during development.

### Why only 3 of 4 feature groups are used

NSL-KDD has 41 features in 4 groups. A connection-tracking agent (real eBPF or
simulated) can only ever observe L3/L4 metadata — it has no application-layer
session visibility. So this project:

| Group | Features | Used? |
|---|---|---|
| Basic | duration, protocol_type, service, flag, src_bytes, dst_bytes, land, wrong_fragment, urgent | ✅ |
| Traffic (2s window) | count, srv_count, serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate, same_srv_rate, diff_srv_rate, srv_diff_host_rate | ✅ |
| Host-traffic (last 100 conns) | dst_host_count, dst_host_srv_count, dst_host_same_srv_rate, dst_host_diff_srv_rate, dst_host_same_src_port_rate, dst_host_srv_diff_host_rate, dst_host_serror_rate, dst_host_srv_serror_rate, dst_host_rerror_rate, dst_host_srv_rerror_rate | ✅ |
| **Content** (deep-session) | num_failed_logins, logged_in, root_shell, num_compromised, su_attempted, num_root, num_file_creations, num_shells, num_access_files, num_outbound_cmds, is_host_login, is_guest_login, hot | ❌ dropped, both offline and live |

`data/nsl_kdd_schema.py` is the **single source of truth** for this feature
contract (column lists, one-hot vocabularies, and the numeric scaling function). It
is imported unchanged by:
- `fl_client/data_loader.py` (offline training from KDDTrain+/partitions)
- `ebpf_agent/feature_extractor.py` (live connection-window feature extraction)
- `fl_client/local_inference.py` (scoring live events with the global model)

This is what makes the live demo genuinely run the federated-trained model on live
traffic, rather than a disconnected toy: the same `encode_record()` function
produces a 112-dimensional vector from both a KDDTrain+ row and a live eBPF
connection window. Verified directly during development (`ebpf_agent/feature_extractor.py`
output piped through `encode_record()` produces exactly `FEATURE_VECTOR_LENGTH`
dimensions for both paths).

Categorical columns (`protocol_type`, `service`, `flag`) are one-hot encoded against
fixed vocabularies (with a trailing `OTHER` bucket) so the vector width/order never
depends on which service names happen to appear at runtime. Numeric columns are
passed through a **fixed, hand-picked scaling function** (log1p-and-cap for
byte/count-like fields, clamp for rate fields already in `[0,1]`) rather than a
fitted `StandardScaler` — federated clients must never fit or share a scaler,
because that would itself leak aggregate statistics about local raw data.

### Non-IID client partitions

`data/partition_data.py` splits KDDTrain+ into 3 skewed shards — real departments
would not see identical attack mixes. Each client's target category mix (see
`CLIENT_PROFILES` in that file):

| Client | Simulated department | DoS | Probe | R2L | U2R |
|---|---|---|---|---|---|
| client-0 | network perimeter | 55% | 30% | 10% | 5% |
| client-1 | mail/auth server | 15% | 15% | 60% | 10% |
| client-2 | public web tier | 30% | 50% | 15% | 5% |

Each client's partition and the held-out `server_test` split each live in **their
own subdirectory / Docker volume** (see [Privacy architecture](#privacy-architecture)).

## Privacy architecture

This is the property the whole project exists to demonstrate, so it's implemented
at the infrastructure level, not just asserted:

- `fl_server` mounts **only** `server_test_data` (public NSL-KDD test split) and
  `model_data` (to publish the aggregated global model). It has **no volume** for
  `client0_data` / `client1_data` / `client2_data` — there is no filesystem path
  from the server to any client's raw traffic.
- Each `fl_client_N` mounts **only its own** partition volume — not its
  siblings', not the server's.
- The only network channel between `fl_server` and the `fl_client_*` containers is
  the Flower gRPC port (`8080`), which carries serialized model parameter arrays.
  It is never published to the host.
- Each client's raw-dataset byte count (used for the privacy metrics below) is
  **self-reported by the client** as part of its `fit()` metrics dict — a single
  integer, exactly like the sample count FedAvg already requires for weighted
  aggregation. The server never reads the file itself.
- `fl_server/server.py` measures **actual** serialized-parameter byte sizes for
  every round (`len(tensor)` on the real Flower payload, not an estimate) and
  exposes them as Prometheus counters (`fl_server_wire_bytes_total`,
  `fl_server_raw_bytes_avoided_total`).
- `scripts/verify_privacy.py` queries those live metrics and prints a PASS/FAIL
  table. Run it after at least one FL round has completed.

## eBPF agent: real vs. simulated capture

`ebpf_agent/agent.py` auto-detects its capture backend at startup and **logs which
one it picked**:

- **Real mode** (bonus, Linux only): requires the container to be on a Linux host
  with `/sys/kernel/btf/vmlinux` present, `bpftrace` on PATH, and root/CAP_BPF.
  Uses `ebpf_agent/bpf_programs/trace_connections.bt`, which traces TCP connection
  lifecycle via the `sock:inet_sock_set_state` tracepoint (the same one
  bcc/bpftrace's `tcplife` tool uses — CO-RE via BTF, no kernel-header compile
  step) plus `tcp_sendmsg`/`tcp_cleanup_rbuf` kprobes for byte counts.
- **Simulated mode** (default, always works): `ebpf_agent/simulated_capture.py`
  generates a realistic mix of benign + low-rate incidental attack-shaped
  connection events at a configurable rate (`SIM_EVENTS_PER_SEC`).

**Real mode was actually exercised during development**, and it surfaced a genuine
finding: on Windows with Docker Desktop's WSL2 backend, the WSL2 kernel *does*
ship BTF and *does* let a `privileged: true` container attach kprobes/tracepoints
— `detect_mode()` correctly detected all four preconditions and selected real
mode. That first run also caught a real bug: bpftrace's parser doesn't support
C-style adjacent string-literal concatenation, so the original multi-line `printf`
format string in `trace_connections.bt` failed with a syntax error, and the agent
had no fallback for "preconditions passed but bpftrace failed at runtime anyway" —
it just went silent. Both are fixed now: the format string is a single literal,
and `agent.py`'s `_capture_supervisor()` falls back to simulated capture if the
real-mode subprocess ever exits, logging why. This is the difference between
"passes a static precondition check" and "actually works" — worth knowing if you
extend this further. macOS Docker Desktop (a different VM implementation) may
still fall back to simulated the way this README originally assumed; either way,
the fallback is no longer a single point of failure.

Force a mode explicitly for testing via `EBPF_FORCE_MODE=real|simulated` in `.env`.

## Definition-of-Done verification

| Requirement | Verified how |
|---|---|
| `docker compose up --build` — every container healthy | Ran the full stack live (twice, on separate runs): all 10 containers (`data_init` + 9 long-running services) reached `healthy`/completed both times |
| Configured FL rounds complete; global accuracy genuinely computed | Live 15-round runs completed in ~65-95s each; `fl_server`'s real Keras `evaluate()` on the held-out test set climbed from an untrained ~10-30% baseline at round 0 to a stable ~72-75% by round 15 both times (exact figures vary run-to-run due to random weight initialization, as expected) |
| Grafana shows every panel populated | All 11 panels confirmed querying real, non-zero Prometheus metrics from the live stack (`fl_server_global_accuracy`, `fl_client_detections_total`, `ebpf_agent_mode_real`, etc.) |
| `generate_attack_traffic.py` → visible real-time detection | Injected a live DoS burst at `client-0`; within seconds `fl_client_0` logged multiple `INTRUSION DETECTED` lines and `fl_client_detections_total` incremented across the `dos`/`probe`/`r2l` categories (a 5-class model on a small non-IID shard won't perfectly separate attack sub-types, but it reliably flags the traffic as anomalous) |
| `verify_privacy.py` prints PASS with byte comparison | Ran against a live 15-round stack: 11.6MB raw dataset vs. 226.6KB transmitted in the most recent round → **52.3x, PASS** |
| Reproducible from README alone in <10 min | `docker compose up --build` is the only required command; image builds are the dominant cost (~5-10 min depending on network/CPU, mostly TensorFlow). Note: on machines with <4GB RAM available to Docker, see the RAM guidance in Troubleshooting below. |

## Kubernetes

`k8s/` mirrors the compose topology as Deployments/Services/a DaemonSet, applied in
one shot:

```bash
# Build images so the cluster's local image cache has them (Docker Desktop's
# Kubernetes shares the same Docker daemon compose uses):
docker compose build
docker tag fl-ids-data_init:latest    fl-ids/data-init:latest
docker tag fl-ids-fl_server:latest    fl-ids/fl-server:latest
docker tag fl-ids-fl_client_0:latest  fl-ids/fl-client:latest
docker tag fl-ids-ebpf_agent_0:latest fl-ids/ebpf-agent:latest

kubectl apply -k k8s/
kubectl -n fl-ids get pods -w
```

Notable differences from the compose topology (both are intentional, and commented
in the manifests themselves):

- **`ebpf-agent` is a single DaemonSet**, not three per-department sidecars. Real
  eBPF tracing is inherently node-scoped, so a DaemonSet (one pod per node) is the
  architecturally correct primitive — unlike compose's three-sidecars-on-one-host
  convenience setup. On Docker Desktop's single-node cluster this schedules exactly
  one pod, so it behaves like an ordinary single-replica Deployment, and all three
  `fl-client` Deployments share that one node's event stream via the `ebpf-agent`
  Service.
- Kubernetes has no native `depends_on: condition: service_completed_successfully`,
  so `fl-server`/`fl-client-*` Deployments each carry a `busybox` `initContainer`
  that polls for their expected partition file before starting the main container,
  achieving the same ordering compose gets from `depends_on` + the `data-init` Job.

This project's primary, fully-verified deployment path is docker-compose (see
[Definition-of-Done verification](#definition-of-done-verification)); the `k8s/`
manifests were validated with `kubectl kustomize k8s/` (renders cleanly, ConfigMap
hash references resolve correctly) but not smoke-tested against a live cluster in
this environment, since doing so would have required enabling Docker Desktop's
Kubernetes integration as a side effect of running this build.

## Troubleshooting

- **Docker Desktop becomes unresponsive / `docker ps` returns 500 errors while the
  stack is running**: this is RAM exhaustion, not a bug in the compose file. The
  full stack runs 4 TensorFlow processes (`fl_server` + 3 `fl_client`s, ~350-450MB
  each) plus 3 lightweight agents, Prometheus, and Grafana — budget **at least
  4GB** of RAM for Docker/the WSL2 VM, more if you have other containers running.
  If you're on Windows and have a `.wslconfig` capping WSL2's memory (`[wsl2]
  memory=...`), raise that limit or free RAM by stopping other containers, then
  restart Docker Desktop. This was hit and resolved during this project's own
  development on an 8GB-RAM machine.
- **Port already in use (3000, 8000, 9090, ...)**: another local project may be
  using it. Copy `.env.example` → `.env` and change `GRAFANA_PORT` /
  `PROMETHEUS_PORT`. `fl_server`/`fl_client` metrics ports are internal-only and
  never published, so they can't conflict with anything on the host.
- **First `docker compose up --build` is slow**: TensorFlow-CPU is a large wheel
  and `ebpf_agent`'s image installs `bpftrace` (pulls in LLVM) via apt. Subsequent
  builds are cached and fast.
- **eBPF agent says "simulated" and you expected "real"**: check `docker compose
  logs ebpf_agent_0` for which precondition failed (`bpftrace` missing, no
  `/sys/kernel/btf/vmlinux`, not running as root) — or, if it briefly said "real"
  and then fell back, bpftrace attached but crashed at runtime (the log line
  right after "REAL bpftrace capture mode" will show bpftrace's stderr). Either
  way this is by design, not a failure: simulated mode is the guaranteed fallback.
- **eBPF agent says "real" unexpectedly on Docker Desktop**: on Windows, Docker
  Desktop's WSL2 backend genuinely does expose kernel BTF to privileged
  containers, so real bpftrace capture can actually engage — this was observed
  during development, not a bug.
- **FL rounds seem stuck at round 0**: `min_available_clients=3` — the server
  waits for all 3 `fl_client_*` containers to connect before round 1 starts. Check
  `docker compose logs fl_client_0` for connection retries.
- **Grafana panels are empty right after startup**: give it one FL round (a few
  seconds to a couple minutes depending on machine) — accuracy/loss panels only
  populate once `fl_server` has completed centralized evaluation at least once.

## Limitations & future work

Honest gaps, since a review panel will ask:

- **Plain FedAvg has no defense against gradient-leakage / model-inversion
  attacks.** An honest-but-curious (or compromised) server could in principle
  attempt to reconstruct properties of a client's local data from its weight
  updates, especially with few local epochs and a small model (both true here).
  This project demonstrates the *data-locality* half of privacy-preserving FL
  (raw data never transmitted) but not the *update-privacy* half.
- **Differential privacy and homomorphic encryption are cited, not implemented.**
  DP-SGD (gradient clipping + calibrated noise before upload) or secure
  aggregation (so the server only ever sees a sum of updates, never an individual
  client's) would close the gap above. Flower has first-class support for both
  (`flwr.server.strategy.DifferentialPrivacyServerSideFixedClipping`, and
  secure-aggregation strategies) — the natural next step.
- **`wrong_fragment` and `urgent` are always 0.** Neither is observable from
  connection metadata alone without deep packet/fragment inspection; this is a
  structural limitation of any connection-tracking-only agent, not a bug.
- **U2R attacks are nearly invisible to a connection-tracking agent by
  definition** — they're privilege-escalation *after* a session is already
  established, which is exactly the "content" feature group this project
  correctly excludes. The non-IID partitioner still allocates a small U2R slice
  per client for the offline model to learn *some* signal from Basic/Traffic
  features, but expect materially lower recall on this class specifically.
- **Real bpftrace mode was live-tested on Windows/WSL2 Docker Desktop** (see
  [eBPF agent](#ebpf-agent-real-vs-simulated-capture) above) but not on a bare-metal
  Linux host or macOS's Docker Desktop VM — behavior there is expected but not
  independently confirmed. Simulated mode remains the fully-verified,
  always-works path this whole demo is built around, and real mode now has a
  runtime fallback rather than depending solely on the static precondition check.
- **Traffic/host-traffic window features are a best-effort reconstruction** of
  NSL-KDD's original definitions from raw connection metadata (see
  `ebpf_agent/feature_extractor.py` docstring for exact semantics) — a real
  connection-tracking implementation would need to match whatever specific
  network monitor originally produced NSL-KDD if bit-for-bit fidelity mattered.
- **Non-IID skew is a synthetic approximation** (`data/partition_data.py`'s
  `CLIENT_PROFILES`), not derived from any real per-department traffic study.

## Phase / Tools mapping

Mapped from the capstone's usual structure — adjust the left column if your review
slides use different phase names, the right-hand mapping to actual files/services
stays the same either way:

| Phase | What it covers | Implemented in |
|---|---|---|
| **Phase 1** — Problem framing & architecture | Threat model (cross-department IDS without centralizing traffic), system architecture, dataset selection & feature-group scoping | This README's Architecture/Dataset sections; `data/nsl_kdd_schema.py` |
| **Phase 2** — Core ML + FL prototype | Local Keras IDS model, Flower client/server, FedAvg aggregation, non-IID data partitioning | `fl_client/model.py`, `fl_client/client.py`, `fl_server/server.py`, `data/partition_data.py` |
| **Capstone** — Full system + live detection + evaluation | Kernel telemetry capture (real/simulated), live feature extraction, real-time inference against the federated model, observability, privacy verification | `ebpf_agent/`, `fl_client/local_inference.py`, `dashboard/`, `scripts/verify_privacy.py` |
| **Tools** | eBPF/bpftrace, Flower, TensorFlow/Keras, Docker Compose, Kubernetes, Prometheus, Grafana | `ebpf_agent/bpf_programs/trace_connections.bt`, `fl_client`/`fl_server` (Flower+Keras), `docker-compose.yml`, `k8s/`, `dashboard/prometheus/`, `dashboard/grafana/` |

## Engineering decisions worth knowing about

Made without stopping to ask, documented here per the brief:

- **Per-client Docker/K8s volumes instead of one shared dataset volume.** A single
  shared "dataset" volume mounted into every container (simplest to wire up) would
  have let `fl_server` read client CSVs directly off disk, quietly undermining the
  entire privacy premise. Isolated volumes + client-self-reported byte counts
  keep the privacy boundary real at the infrastructure level.
- **Numeric feature scaling is a fixed function, not a fitted scaler**, for the
  same reason: a `StandardScaler` fit on a client's local data and shared (even
  implicitly, by shipping its parameters) would leak aggregate statistics about
  that client's raw traffic.
- **`local_inference.py` is a separate module from `client.py`**, even though
  Flower's client and the live-scoring loop live in the same process/container —
  kept them independently testable and easier to reason about.
- **eBPF agent HTTP ports are published to the host** (`19200`-`19202`) purely so
  `scripts/generate_attack_traffic.py` and a live demo presenter can hit them from
  outside Docker. This is unrelated to, and doesn't weaken, the
  fl_client↔fl_server privacy boundary described above.





cd fl-ids-project
docker compose up --build      # first time, or after code changes
# or, once images exist:
docker compose up -d           # fast restart, runs in background