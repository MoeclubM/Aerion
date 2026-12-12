"""Run real SOCKS echo transfers with traffic control only on the proxy hop."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

from protocol_performance import build

PROFILES = {
    "local": "limit 10000",
    "wan": "limit 512 delay 20ms rate 50mbit",
    "mobile": "limit 192 delay 45ms loss 0.5% rate 12mbit",
    "narrow": "limit 64 delay 12ms rate 2mbit",
}
# Each invocation gets new queues, discarded on namespace exit. Never run the
# test binary as root or disrupt loopback traffic on the runner itself.
RUN = r"""
ip link set lo mtu 1500 up
tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
for band in 2 3; do
    tc qdisc add dev lo parent 1:$band handle $band: netem $1
done
tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:2
tc filter add dev lo parent 1: protocol ip prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
NETWORK_PROFILE="$2" setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    "$3" --ignored --exact network_matrix --nocapture
tc -s qdisc show dev lo
"""


def measure(binary, profile, log):
    with log.open("w") as out:
        result = subprocess.run(
            ["sudo", "unshare", "--net", "bash", "-euc", RUN, "netem",
             PROFILES[profile], profile, str(binary)], stdout=out, stderr=subprocess.STDOUT,
        )
    raw = log.read_text()
    print(raw, flush=True)
    result.check_returncode()
    counters = re.findall(r"qdisc netem [23]: [^\n]*\n\s*Sent (\d+) bytes", raw)
    if len(counters) != 2 or min(map(int, counters)) < 256 * 1024:
        raise RuntimeError("Insufficient traffic in one or both netem directions")
    rows = {}
    for line in raw.splitlines():
        if line.startswith(f"NETWORK {profile} "):
            _, _, link, *metrics = line.split()
            rows[link] = list(map(float, metrics))
    if set(rows) != {"AnyTls", "MieruTcp", "MieruUdp"} or any(len(r) != 5 for r in rows.values()):
        raise RuntimeError("Missing network samples")
    return rows


def main():
    current = Path.cwd()
    baseline = current / ".performance-baseline"
    results = current / "performance-results"
    results.mkdir(exist_ok=True)
    shutil.copy2(current / "tests/underlay.rs", baseline / "tests/underlay.rs")
    lines = ["## AnyTLS and Mieru", "",
             "Median of three runs, baseline → candidate. Payload goodput counts echoed bytes once.",
             "", "| Profile | Link | 64 B p50 ms | 64 B p95 ms | Bulk Mbit/s | 4 streams ms | Repeated Mbit/s |",
             "|---|---|---:|---:|---:|---:|---:|"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        hashes = set()
        for name, root in [("base", baseline), ("head", current)]:
            revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            print(name, revision, flush=True)
            build(root, tmp / name, tmp / "target" / name, ("--test", "underlay"))
            digest = hashlib.sha256((tmp / name).read_bytes()).hexdigest()
            hashes.add(digest)
            with (results / "versions.txt").open("a") as out:
                print(name, revision, digest, file=out)
        if len(hashes) != 2:
            raise RuntimeError("Identical test binaries")
        for profile in PROFILES:
            samples = {"base": [], "head": []}
            for i in range(3):
                for name in (["base", "head"] if i % 2 == 0 else ["head", "base"]):
                    print(f"{profile} {name} round {i + 1}", flush=True)
                    log = results / f"{profile}-{i}-{name}.log"
                    samples[name].append(measure(tmp / name, profile, log))
            for link in samples["base"][0]:
                cells = [profile, link]
                for i in range(5):
                    pair = [statistics.median(run[link][i] for run in samples[key])
                            for key in ("base", "head")]
                    cells.append(f"{pair[0]:.3f} → {pair[1]:.3f}")
                lines.append("| " + " | ".join(cells) + " |")
                print(lines[-1], flush=True)
            (results / "summary.md").write_text("\n".join(lines) + "\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print("\n".join(lines), file=out)


if __name__ == "__main__":
    main()
