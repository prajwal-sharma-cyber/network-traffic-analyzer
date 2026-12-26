"""Outbound data-volume check for connection logs (defensive).

Reads a CSV export (timestamp,src,dst,bytes_out) from a firewall, proxy or
Zeek conn.log and flags internal hosts sending unusually large volumes to a
single external destination - a possible data-exfiltration pattern
(MITRE ATT&CK T1048, Exfiltration Over Alternative Protocol, and T1041,
Exfiltration Over C2 Channel).

A single large transfer can be a legitimate backup or software sync, so the
output is a triage lead, not a verdict: check whether the destination is a
known backup/cloud service and whether the transfer matches a change record.
"""
import csv
import sys
from collections import defaultdict

DEFAULT_THRESHOLD_BYTES = 100 * 1024 * 1024  # 100 MiB to one destination


def load_rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def find_large_transfers(rows, threshold=DEFAULT_THRESHOLD_BYTES):
    """Aggregate bytes_out per (src, dst) and flag pairs over the threshold."""
    totals = defaultdict(int)
    counts = defaultdict(int)
    for row in rows:
        try:
            sent = int(row["bytes_out"])
        except (KeyError, TypeError, ValueError):
            continue  # skip malformed rows rather than guessing
        key = (row["src"], row["dst"])
        totals[key] += sent
        counts[key] += 1
    findings = []
    for (src, dst), total in sorted(totals.items(), key=lambda kv: -kv[1]):
        if total >= threshold:
            findings.append({
                "src": src, "dst": dst, "bytes_out": total,
                "connections": counts[(src, dst)],
                "severity": "HIGH" if total >= threshold * 5 else "MEDIUM",
            })
    return findings


def main(argv):
    path = argv[1] if len(argv) > 1 else "sample_outbound.csv"
    findings = find_large_transfers(load_rows(path))
    if not findings:
        print("No destination received an unusually large outbound volume.")
        return 0
    for f in findings:
        mib = f["bytes_out"] / (1024 * 1024)
        print(f"[{f['severity']}] {f['src']} -> {f['dst']}: "
              f"{mib:.1f} MiB over {f['connections']} connection(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
