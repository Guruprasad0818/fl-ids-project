"""
Simulated connection-event generator -- the fallback capture backend that
ALWAYS works (Mac/Windows Docker Desktop, no privileges, no Linux
kernel). Produces the same normalized event shape real bpftrace capture
would produce, at a configurable rate, with a realistic mix of benign
traffic plus a low background rate of attack-shaped connections so the
system isn't silent before scripts/generate_attack_traffic.py runs.

Normalized event schema (matches agent.py / real capture):
  {timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
   process_name, bytes_sent, bytes_recv, duration_ms, flag}
`flag` is an extension beyond the 10 base fields: a coarse TCP-outcome
hint (SF/S0/REJ/RSTO/RSTR) that both simulated and real bpftrace capture
can derive (state-transition outcome), and that feature_extractor.py
needs to compute NSL-KDD-style error-rate features.
"""
import random
import time

NORMAL_PROCESSES = ["chrome", "firefox", "curl", "python3", "node", "sshd", "nginx", "postgres", "systemd"]
SUSPICIOUS_PROCESSES = ["nc", "nmap", "hydra", "python3", "bash", "sqlmap"]

COMMON_SERVICE_PORTS = [80, 443, 22, 21, 25, 53, 110, 143, 993, 3306, 5432, 8080]

LOCAL_SUBNET = "10.42.{}.{}"


def _rand_ip(rng: random.Random) -> str:
    return LOCAL_SUBNET.format(rng.randint(0, 5), rng.randint(2, 254))


def _normal_event(rng: random.Random, node_ip: str) -> dict:
    dst_port = rng.choice(COMMON_SERVICE_PORTS)
    return {
        "timestamp": time.time(),
        "src_ip": node_ip,
        "dst_ip": _rand_ip(rng),
        "src_port": rng.randint(1024, 65535),
        "dst_port": dst_port,
        "protocol": "udp" if dst_port in (53,) else "tcp",
        "process_name": rng.choice(NORMAL_PROCESSES),
        "bytes_sent": rng.randint(40, 4000),
        "bytes_recv": rng.randint(40, 12000),
        "duration_ms": rng.randint(5, 4000),
        "flag": "SF",
    }


def _probe_event(rng: random.Random, node_ip: str, target_ip: str = None) -> dict:
    return {
        "timestamp": time.time(),
        "src_ip": node_ip,
        "dst_ip": target_ip or _rand_ip(rng),
        "src_port": rng.randint(1024, 65535),
        "dst_port": rng.randint(1, 1024),
        "protocol": "tcp",
        "process_name": rng.choice(SUSPICIOUS_PROCESSES),
        "bytes_sent": rng.randint(0, 20),
        "bytes_recv": 0,
        "duration_ms": rng.randint(0, 5),
        "flag": rng.choice(["S0", "REJ"]),
    }


def _dos_event(rng: random.Random, node_ip: str, target_ip: str, target_port: int) -> dict:
    return {
        "timestamp": time.time(),
        "src_ip": node_ip,
        "dst_ip": target_ip,
        "src_port": rng.randint(1024, 65535),
        "dst_port": target_port,
        "protocol": "tcp",
        "process_name": rng.choice(SUSPICIOUS_PROCESSES),
        "bytes_sent": rng.randint(0, 10),
        "bytes_recv": 0,
        "duration_ms": rng.randint(0, 2),
        "flag": "S0",
    }


def _auth_failure_event(rng: random.Random, node_ip: str, target_ip: str) -> dict:
    return {
        "timestamp": time.time(),
        "src_ip": node_ip,
        "dst_ip": target_ip,
        "src_port": rng.randint(1024, 65535),
        "dst_port": rng.choice([21, 22, 23]),
        "protocol": "tcp",
        "process_name": "sshd",
        "bytes_sent": rng.randint(20, 100),
        "bytes_recv": rng.randint(10, 50),
        "duration_ms": rng.randint(50, 300),
        "flag": "REJ",
    }


class SimulatedCapture:
    """Background-noise-only generator. Attack-shaped bursts triggered
    on demand (see agent.py's /inject endpoint, used by
    scripts/generate_attack_traffic.py) go through a separate path so
    the demo can reliably light up the dashboard on cue; this class just
    keeps a believable low level of both normal and incidental
    attack-shaped traffic flowing so panels are never empty."""

    def __init__(self, node_ip: str, events_per_sec: float = 5.0, seed: int = None):
        self.node_ip = node_ip
        self.events_per_sec = events_per_sec
        self.rng = random.Random(seed)

    def next_batch(self, elapsed_sec: float) -> list:
        expected = self.events_per_sec * elapsed_sec
        n_events = self.rng.gauss(expected, max(expected * 0.3, 0.1))
        n_events = max(0, int(round(n_events)))
        events = []
        for _ in range(n_events):
            r = self.rng.random()
            if r < 0.90:
                events.append(_normal_event(self.rng, self.node_ip))
            elif r < 0.95:
                events.append(_probe_event(self.rng, self.node_ip))
            elif r < 0.98:
                target = _rand_ip(self.rng)
                events.append(_dos_event(self.rng, self.node_ip, target, rng_port(self.rng)))
            else:
                target = _rand_ip(self.rng)
                events.append(_auth_failure_event(self.rng, self.node_ip, target))
        return events


def rng_port(rng: random.Random) -> int:
    return rng.choice(COMMON_SERVICE_PORTS)
