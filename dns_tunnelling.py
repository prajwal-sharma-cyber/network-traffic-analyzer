"""DNS tunnelling heuristics over a DNS query CSV export.

Tunnelling tools smuggle data in long, high-entropy subdomains and often
prefer TXT/NULL records. This flags, per registered domain: very long
labels, high-entropy labels, and a high share of TXT/NULL queries.
Defensive triage only - a flag is a lead to investigate, not proof
(CDNs and anti-spam lookups can look similar). ATT&CK T1071.004 / T1048.003.

Usage: python dns_tunnelling.py sample_dns.csv
CSV columns: src_ip,domain,query_type
"""
import csv, math, sys
from collections import Counter, defaultdict

def entropy(s):
    if not s: return 0.0
    counts = Counter(s)
    return -sum((c/len(s)) * math.log2(c/len(s)) for c in counts.values())

def registered(domain):
    parts = domain.rstrip(".").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()

def analyse(rows):
    by_domain = defaultdict(list)
    for r in rows:
        by_domain[registered(r["domain"])].append(r)
    findings = []
    for domain, queries in sorted(by_domain.items()):
        reasons, score = [], 0
        labels = [q["domain"].split(".")[0] for q in queries]
        long_labels = [l for l in labels if len(l) >= 40]
        if long_labels:
            score += 40; reasons.append(f"{len(long_labels)} label(s) >= 40 chars (longest {max(map(len,long_labels))})")
        high_ent = [l for l in labels if len(l) >= 20 and entropy(l) >= 4.0]
        if high_ent:
            score += 30; reasons.append(f"{len(high_ent)} high-entropy label(s) (encoded-looking)")
        txt = [q for q in queries if q.get("query_type","").upper() in ("TXT","NULL")]
        if len(queries) >= 10 and len(txt)/len(queries) >= 0.5:
            score += 30; reasons.append(f"{len(txt)}/{len(queries)} TXT/NULL queries")
        if score:
            level = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
            findings.append({"domain": domain, "queries": len(queries),
                             "score": score, "level": level, "reasons": reasons})
    return sorted(findings, key=lambda f: -f["score"])

if __name__ == "__main__":
    with open(sys.argv[1] if len(sys.argv) > 1 else "sample_dns.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    findings = analyse(rows)
    if not findings:
        print("No DNS tunnelling indicators found.")
    for f in findings:
        print(f"[{f['level']}] {f['domain']} score={f['score']} queries={f['queries']}: " + "; ".join(f["reasons"]))
