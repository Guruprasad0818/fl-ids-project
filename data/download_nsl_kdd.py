#!/usr/bin/env python3
"""
Download NSL-KDD (KDDTrain+.txt / KDDTest+.txt), cache to data/raw/.

Tries the confirmed-working GitHub mirror first. If both files are
unreachable (offline, corporate proxy, GitHub blocked, etc.) it falls
back to generating a synthetic dataset with the same 43-column schema,
similar value ranges, and a ~20% attack ratio spread across
DoS/Probe/R2L/U2R -- so the rest of the pipeline (partitioning,
training, live inference) never hard-fails for lack of network access.
"""
import os
import sys
import random
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from data.nsl_kdd_schema import NSL_KDD_COLUMNS, PROTOCOL_TYPES, SERVICES, FLAGS

RAW_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw")

SOURCES = {
    "KDDTrain+.txt": [
        "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt",
        "https://github.com/jmnwong/NSL-KDD-Dataset/raw/refs/heads/master/KDDTrain+.txt",
    ],
    "KDDTest+.txt": [
        "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt",
        "https://github.com/jmnwong/NSL-KDD-Dataset/raw/refs/heads/master/KDDTest+.txt",
    ],
}

ATTACK_LABELS = {
    "dos": ["neptune", "smurf", "back", "teardrop", "pod", "land"],
    "probe": ["satan", "ipsweep", "portsweep", "nmap"],
    "r2l": ["warezclient", "guess_passwd", "ftp_write", "imap"],
    "u2r": ["buffer_overflow", "rootkit", "loadmodule", "perl"],
}


def _download(url: str, dest: str, timeout: int = 15) -> bool:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as f:
            f.write(resp.read())
        if os.path.getsize(dest) < 1000:
            os.remove(dest)
            return False
        return True
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as e:
        print(f"  [!] fetch failed from {url}: {e}")
        return False


def _synth_row(rng: random.Random, is_attack: bool, category: str = None) -> list:
    proto = rng.choice(PROTOCOL_TYPES)
    service = rng.choice(SERVICES)
    if is_attack:
        flag = rng.choice(["S0", "REJ", "RSTR", "RSTO"])
        duration = rng.choice([0, 0, rng.randint(0, 5)])
        src_bytes = rng.randint(0, 200)
        dst_bytes = rng.randint(0, 50)
        count = rng.randint(50, 511)
        srv_count = rng.randint(50, 511)
        serror_rate = round(rng.uniform(0.7, 1.0), 2)
        srv_serror_rate = round(rng.uniform(0.7, 1.0), 2)
        same_srv_rate = round(rng.uniform(0.0, 0.3), 2)
        diff_srv_rate = round(rng.uniform(0.5, 1.0), 2)
        dst_host_count = rng.randint(100, 255)
        dst_host_srv_count = rng.randint(0, 50)
        label = rng.choice(ATTACK_LABELS[category or rng.choice(list(ATTACK_LABELS))])
    else:
        flag = "SF"
        duration = rng.randint(0, 300)
        src_bytes = rng.randint(0, 5000)
        dst_bytes = rng.randint(0, 10000)
        count = rng.randint(1, 20)
        srv_count = rng.randint(1, 20)
        serror_rate = 0.0
        srv_serror_rate = 0.0
        same_srv_rate = round(rng.uniform(0.8, 1.0), 2)
        diff_srv_rate = round(rng.uniform(0.0, 0.1), 2)
        dst_host_count = rng.randint(1, 50)
        dst_host_srv_count = rng.randint(1, 50)
        label = "normal"

    row = {
        "duration": duration, "protocol_type": proto, "service": service,
        "flag": flag, "src_bytes": src_bytes, "dst_bytes": dst_bytes,
        "land": 0, "wrong_fragment": 0, "urgent": 0, "hot": 0,
        "num_failed_logins": 0, "logged_in": 0 if is_attack else rng.choice([0, 1]),
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": count, "srv_count": srv_count, "serror_rate": serror_rate,
        "srv_serror_rate": srv_serror_rate,
        "rerror_rate": round(rng.uniform(0, 0.2), 2),
        "srv_rerror_rate": round(rng.uniform(0, 0.2), 2),
        "same_srv_rate": same_srv_rate, "diff_srv_rate": diff_srv_rate,
        "srv_diff_host_rate": round(rng.uniform(0, 0.3), 2),
        "dst_host_count": dst_host_count, "dst_host_srv_count": dst_host_srv_count,
        "dst_host_same_srv_rate": round(rng.uniform(0.5, 1.0), 2) if not is_attack else round(rng.uniform(0, 0.4), 2),
        "dst_host_diff_srv_rate": round(rng.uniform(0, 0.2), 2),
        "dst_host_same_src_port_rate": round(rng.uniform(0, 1.0), 2),
        "dst_host_srv_diff_host_rate": round(rng.uniform(0, 0.3), 2),
        "dst_host_serror_rate": serror_rate,
        "dst_host_srv_serror_rate": srv_serror_rate,
        "dst_host_rerror_rate": round(rng.uniform(0, 0.2), 2),
        "dst_host_srv_rerror_rate": round(rng.uniform(0, 0.2), 2),
        "label": label, "difficulty": rng.randint(1, 21),
    }
    return [row[c] for c in NSL_KDD_COLUMNS]


def _generate_synthetic(path: str, n_rows: int, seed: int):
    """~20% attack ratio, spread across DoS/Probe/R2L/U2R (roughly
    matching NSL-KDD's real-world class imbalance: DoS >> Probe > R2L > U2R)."""
    rng = random.Random(seed)
    category_weights = [("dos", 0.60), ("probe", 0.25), ("r2l", 0.12), ("u2r", 0.03)]
    with open(path, "w") as f:
        for _ in range(n_rows):
            is_attack = rng.random() < 0.20
            category = None
            if is_attack:
                r = rng.random()
                acc = 0.0
                for cat, w in category_weights:
                    acc += w
                    if r <= acc:
                        category = cat
                        break
                category = category or "dos"
            row = _synth_row(rng, is_attack, category)
            f.write(",".join(str(v) for v in row) + "\n")
    print(f"  [synthetic] wrote {n_rows} rows -> {path}")


def ensure_dataset(force: bool = False) -> dict:
    os.makedirs(RAW_DIR, exist_ok=True)
    result = {}
    for fname, urls in SOURCES.items():
        dest = os.path.join(RAW_DIR, fname)
        if os.path.exists(dest) and not force:
            print(f"[cache] {fname} already present at {dest}")
            result[fname] = "cached"
            continue
        ok = False
        for url in urls:
            print(f"[download] trying {url}")
            if _download(url, dest):
                print(f"  [ok] saved -> {dest}")
                ok = True
                break
        if not ok:
            print(f"[fallback] all sources unreachable for {fname}; generating synthetic data")
            n_rows = 125973 if "Train" in fname else 22544
            _generate_synthetic(dest, n_rows, seed=42 if "Train" in fname else 43)
            result[fname] = "synthetic"
        else:
            result[fname] = "downloaded"
    return result


if __name__ == "__main__":
    status = ensure_dataset(force="--force" in sys.argv)
    print("\nDataset status:")
    for k, v in status.items():
        print(f"  {k}: {v}")
