"""Beaconing detector for connection logs.

Malware C2 often "beacons": the infected host connects to the same
destination at very regular intervals. Human traffic is bursty and
irregular, so low variation between connection intervals is a useful
triage signal (ATT&CK T1071 Application Layer Protocol, T1132 Data
Encoding is a related C2 pattern).

Input is a CSV of connections exported from a firewall, proxy or
Zeek conn.log, with columns: timestamp,src,dst,dst_port
Timestamps may be ISO-8601 or epoch seconds. Synthetic sample data
only - never commit captures of real traffic.
"""
import csv
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone


def parse_time(value):
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()


def load_connections(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def detect_beaconing(rows, min_connections=5, max_cv=0.15, min_mean_interval=10.0):
    """Flag (src, dst, port) groups whose intervals are suspiciously regular.

    CV = stdev / mean of the gaps. A perfect 60s beacon has CV ~0;
    normal browsing is usually well above 0.5.
    """
    groups = defaultdict(list)
    for row in rows:
        key = (row["src"].strip(), row["dst"].strip(), str(row["dst_port"]).strip())
        groups[key].append(parse_time(row["timestamp"]))

    findings = []
    for (src, dst, port), times in sorted(groups.items()):
        times.sort()
        if len(times) < min_connections:
            continue
        gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(gaps) < min_connections - 1:
            continue
        mean = statistics.mean(gaps)
        if mean < min_mean_interval:
            continue
        cv = statistics.pstdev(gaps) / mean if mean else 0.0
        if cv <= max_cv:
            findings.append({
                "src": src, "dst": dst, "dst_port": port,
                "connections": len(times),
                "mean_interval_s": round(mean, 1),
                "cv": round(cv, 3),
                "severity": "High" if cv <= 0.05 else "Medium",
            })
    return findings


def main(argv=None):
    argv = argv or sys.argv[1:]
    path = argv[0] if argv else "sample_connections.csv"
    findings = detect_beaconing(load_connections(path))
    if not findings:
        print("No beaconing patterns found.")
        return 0
    for f in findings:
        print(f"[{f['severity']}] BEACONING {f['src']} -> {f['dst']}:{f['dst_port']} "
              f"{f['connections']} connections, every ~{f['mean_interval_s']}s "
              f"(CV {f['cv']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
