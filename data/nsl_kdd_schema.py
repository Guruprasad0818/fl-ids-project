"""
Shared NSL-KDD feature schema.

This module is the single source of truth for which of the 41 NSL-KDD
features are used, in what order, and how categorical columns are
one-hot encoded. It is imported by:
  - data/download_nsl_kdd.py + partitioning (offline training data)
  - fl_client/data_loader.py (training)
  - ebpf_agent/feature_extractor.py (live feature vector construction)
  - fl_client/local_inference.py (scoring live events with the global model)

Using one shared module guarantees the offline-trained model and the
live inference path see the exact same feature space -- see README
"Dataset" section for why this matters.
"""

from __future__ import annotations
from dataclasses import dataclass, field

# --- Full NSL-KDD column layout (41 features + label + difficulty) -------
NSL_KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label",
    "difficulty",
]

# --- Feature groups --------------------------------------------------------
# "Content" features require deep packet / application-layer session
# inspection (failed login counts, shell access, root escalation, etc).
# A connection-tracking agent (real eBPF or simulated) only ever sees
# L3/L4 metadata, so these are dropped from BOTH training and inference.
CONTENT_FEATURES_DROPPED = [
    "num_failed_logins", "logged_in", "root_shell", "num_compromised",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "hot",
]

BASIC_FEATURES = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "land", "wrong_fragment", "urgent",
]

TRAFFIC_FEATURES = [
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate",
]

HOST_TRAFFIC_FEATURES = [
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

USED_FEATURES = BASIC_FEATURES + TRAFFIC_FEATURES + HOST_TRAFFIC_FEATURES
CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
NUMERIC_FEATURES = [f for f in USED_FEATURES if f not in CATEGORICAL_FEATURES]

# Fixed vocabularies for one-hot encoding so the live agent (which will
# never observe every NSL-KDD service/flag value) still produces a
# vector of identical width/order to the one used at training time.
PROTOCOL_TYPES = ["tcp", "udp", "icmp"]

SERVICES = [
    "http", "smtp", "finger", "domain_u", "auth", "telnet", "ftp", "eco_i",
    "ntp_u", "ecr_i", "other", "private", "pop_3", "ftp_data", "rje", "time",
    "mtp", "link", "remote_job", "gopher", "ssh", "name", "whois", "domain",
    "login", "imap4", "daytime", "ctf", "nntp", "shell", "IRC", "nnsp",
    "http_443", "exec", "printer", "efs", "courier", "uucp", "klogin",
    "kshell", "echo", "discard", "systat", "supdup", "iso_tsap", "hostnames",
    "csnet_ns", "pop_2", "sunrpc", "uucp_path", "netbios_ns", "netbios_ssn",
    "netbios_dgm", "sql_net", "vmnet", "bgp", "Z39_50", "ldap", "netstat",
    "urh_i", "X11", "urp_i", "pm_dump", "tftp_u", "tim_i", "red_i",
    "http_2784", "harvest", "aol", "http_8001",
]

FLAGS = [
    "SF", "S0", "REJ", "RSTR", "RSTO", "SH", "S1", "S2", "RSTOS0", "S3", "OTH",
]

# Map raw IANA/well-known protocol numbers -> NSL-KDD protocol_type strings.
IP_PROTO_TO_NAME = {6: "tcp", 17: "udp", 1: "icmp"}

# Map common ports -> NSL-KDD service names (subset relevant to a
# connection-tracking agent that only sees dst_port).
PORT_TO_SERVICE = {
    80: "http", 443: "http_443", 8001: "http_8001", 25: "smtp", 79: "finger",
    53: "domain_u", 113: "auth", 23: "telnet", 21: "ftp", 20: "ftp_data",
    123: "ntp_u", 110: "pop_3", 143: "imap4", 22: "ssh", 513: "login",
    514: "shell", 119: "nntp", 194: "IRC", 179: "bgp", 389: "ldap",
    111: "sunrpc", 137: "netbios_ns", 138: "netbios_dgm", 139: "netbios_ssn",
    1433: "sql_net", 179: "bgp", 37: "time", 512: "exec", 515: "printer",
}
DEFAULT_SERVICE = "private"


# --- Numeric scaling -------------------------------------------------------
# Federated clients must never fit/share a scaler (that would mean sharing
# statistics derived from raw local data, which is exactly what this
# project avoids). Instead every numeric feature is passed through a fixed,
# hand-picked transform based on NSL-KDD's known value ranges. The SAME
# function is called by data_loader.py (offline training) and
# feature_extractor.py (live inference) so both paths normalize identically
# without any shared fitted state.
_LOG_SCALE_FEATURES = {
    "duration": 500.0, "src_bytes": 1e6, "dst_bytes": 1e6,
    "count": 511.0, "srv_count": 511.0,
    "dst_host_count": 255.0, "dst_host_srv_count": 255.0,
}
# Rate features are already in [0, 1] in NSL-KDD and computed the same way
# live (fraction of a window) -- passed through unchanged.
_RATE_FEATURES = {
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
}
# Tiny-range counters, used as-is (0/1 flags or single-digit counts).
_PASSTHROUGH_FEATURES = {"land", "wrong_fragment", "urgent"}


def scale_numeric(name: str, value: float) -> float:
    """Map a raw numeric feature value to a bounded ~[0,1] range."""
    value = float(value)
    if name in _LOG_SCALE_FEATURES:
        cap = _LOG_SCALE_FEATURES[name]
        import math
        return min(math.log1p(max(value, 0.0)) / math.log1p(cap), 1.0)
    if name in _RATE_FEATURES:
        return max(0.0, min(value, 1.0))
    if name in _PASSTHROUGH_FEATURES:
        return max(0.0, min(value, 1.0))
    return value


def one_hot_index(value: str, vocabulary: list) -> int:
    """Return index of value in vocabulary, or len(vocabulary) for 'unseen'
    (an explicit trailing OTHER bucket keeps vector width fixed)."""
    try:
        return vocabulary.index(value)
    except ValueError:
        return len(vocabulary)


def encoded_feature_names() -> list:
    """Full ordered list of column names AFTER one-hot encoding. This
    defines the exact input width/order of the Keras model."""
    names = []
    for f in USED_FEATURES:
        if f == "protocol_type":
            names += [f"protocol_type={v}" for v in PROTOCOL_TYPES] + ["protocol_type=OTHER"]
        elif f == "service":
            names += [f"service={v}" for v in SERVICES] + ["service=OTHER"]
        elif f == "flag":
            names += [f"flag={v}" for v in FLAGS] + ["flag=OTHER"]
        else:
            names.append(f)
    return names


FEATURE_VECTOR_LENGTH = len(encoded_feature_names())


def encode_record(values: dict) -> list:
    """Turn a dict of {feature_name: raw_value} (covering USED_FEATURES)
    into the fixed-width, fixed-order encoded vector the model consumes.
    Called identically by data_loader.py (offline CSV rows) and
    feature_extractor.py (live connection windows) -- this is what
    guarantees train/inference feature parity."""
    vec = []
    for f in USED_FEATURES:
        if f == "protocol_type":
            idx = one_hot_index(values.get(f, ""), PROTOCOL_TYPES)
            oh = [0.0] * (len(PROTOCOL_TYPES) + 1)
            oh[idx] = 1.0
            vec += oh
        elif f == "service":
            idx = one_hot_index(values.get(f, ""), SERVICES)
            oh = [0.0] * (len(SERVICES) + 1)
            oh[idx] = 1.0
            vec += oh
        elif f == "flag":
            idx = one_hot_index(values.get(f, ""), FLAGS)
            oh = [0.0] * (len(FLAGS) + 1)
            oh[idx] = 1.0
            vec += oh
        else:
            vec.append(scale_numeric(f, values.get(f, 0)))
    return vec

# --- Attack category mapping (NSL-KDD label -> coarse category) -----------
ATTACK_CATEGORY = {
    "normal": "normal",
    # DoS
    "back": "dos", "land": "dos", "neptune": "dos", "pod": "dos",
    "smurf": "dos", "teardrop": "dos", "apache2": "dos", "udpstorm": "dos",
    "processtable": "dos", "worm": "dos", "mailbomb": "dos",
    # Probe
    "satan": "probe", "ipsweep": "probe", "nmap": "probe",
    "portsweep": "probe", "mscan": "probe", "saint": "probe",
    # R2L
    "guess_passwd": "r2l", "ftp_write": "r2l", "imap": "r2l",
    "phf": "r2l", "multihop": "r2l", "warezmaster": "r2l",
    "warezclient": "r2l", "spy": "r2l", "xlock": "r2l", "xsnoop": "r2l",
    "snmpguess": "r2l", "snmpgetattack": "r2l", "httptunnel": "r2l",
    "sendmail": "r2l", "named": "r2l",
    # U2R
    "buffer_overflow": "u2r", "loadmodule": "u2r", "rootkit": "u2r",
    "perl": "u2r", "sqlattack": "u2r", "xterm": "u2r", "ps": "u2r",
}

LABEL_CLASSES = ["normal", "dos", "probe", "r2l", "u2r"]


def label_to_category(label: str) -> str:
    return ATTACK_CATEGORY.get(label.strip().lower(), "dos")


@dataclass
class ConnectionRecord:
    """One normalized connection-level record as produced by the eBPF
    agent (real or simulated) OR reconstructed from a raw NSL-KDD row for
    offline training. Field names intentionally mirror NSL-KDD basic
    features plus the raw fields agent.py emits."""
    duration: float = 0.0
    protocol_type: str = "tcp"
    service: str = DEFAULT_SERVICE
    flag: str = "SF"
    src_bytes: int = 0
    dst_bytes: int = 0
    land: int = 0
    wrong_fragment: int = 0
    urgent: int = 0
