"""Port-scan fan-out detector for flow CSV exports (defensive, offline).

A scanner fans out: one source touches many destination hosts and/or many
ports, usually with tiny flows and few replies. This groups flows by source
and flags fan-out above a threshold (MITRE T1046 Network Service Discovery).
It reads exported flow records only; it never sends traffic.
Input CSV columns: src,dst,dst_port,bytes
"""
import csv, sys
from collections import defaultdict

def analyse(rows, host_threshold=10, port_threshold=20):
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["src"]].append(r)
    findings = []
    for src, flows in sorted(by_src.items()):
        hosts = {f["dst"] for f in flows}
        ports = {int(f["dst_port"]) for f in flows}
        pairs = {(f["dst"], int(f["dst_port"])) for f in flows}
        total_bytes = sum(int(f.get("bytes") or 0) for f in flows)
        avg_bytes = total_bytes / len(flows) if flows else 0
        if len(hosts) >= host_threshold or len(ports) >= port_threshold:
            severity = "HIGH" if len(pairs) >= 50 else "MEDIUM"
            findings.append({"src": src, "severity": severity, "mitre": "T1046",
                             "dst_hosts": len(hosts), "dst_ports": len(ports),
                             "host_port_pairs": len(pairs), "flows": len(flows),
                             "avg_bytes": round(avg_bytes, 1)})
    return findings

def main(path):
    with open(path, newline="") as fh:
        findings = analyse(list(csv.DictReader(fh)))
    if not findings:
        print("No port-scan fan-out detected.")
    for f in findings:
        print(f"{f['severity']} {f['src']} fan-out: {f['dst_hosts']} hosts, "
              f"{f['dst_ports']} ports, {f['host_port_pairs']} host:port pairs, "
              f"avg {f['avg_bytes']} bytes/flow (MITRE {f['mitre']})")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample_fanout.csv")
