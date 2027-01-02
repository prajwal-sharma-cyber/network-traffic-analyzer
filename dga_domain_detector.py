"""DGA domain detector: flag algorithmically generated-looking domains (offline).

Malware using a domain generation algorithm (MITRE ATT&CK T1568.002) queries
long, high-entropy, vowel-poor domains that no human would type. This scores
the registrable label of each domain in a DNS CSV export on Shannon entropy,
vowel ratio, digit ratio and length, and explains every point. It is a
triage heuristic, not a verdict: CDNs and cloud hostnames can score high,
so allowlist known-good infrastructure before alerting on it.
"""
import csv, math, sys
from collections import Counter

def entropy(label):
    if not label: return 0.0
    counts = Counter(label); n = len(label)
    return -sum((c/n) * math.log2(c/n) for c in counts.values())

def score_domain(domain):
    parts = [p for p in domain.strip().lower().rstrip(".").split(".") if p and p != "www"]
    label = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    letters = [c for c in label if c.isalpha()]
    vowel_ratio = (sum(c in "aeiou" for c in letters) / len(letters)) if letters else 0.0
    digit_ratio = (sum(c.isdigit() for c in label) / len(label)) if label else 0.0
    ent = entropy(label); reasons = []; score = 0
    if ent >= 3.5: score += 40; reasons.append(f"high entropy {ent:.2f}")
    elif ent >= 3.0: score += 20; reasons.append(f"raised entropy {ent:.2f}")
    if letters and vowel_ratio < 0.2: score += 30; reasons.append(f"vowel ratio {vowel_ratio:.2f}")
    if digit_ratio >= 0.25: score += 15; reasons.append(f"digit ratio {digit_ratio:.2f}")
    if len(label) >= 16: score += 15; reasons.append(f"long label ({len(label)} chars)")
    severity = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
    return {"domain": domain, "label": label, "entropy": round(ent, 2),
            "vowel_ratio": round(vowel_ratio, 2), "score": score,
            "severity": severity, "reasons": reasons}

def analyse(rows):
    return sorted((dict(score_domain(r["domain"]), src=r.get("src", ""))
                   for r in rows if r.get("domain")),
                  key=lambda f: -f["score"])

SAMPLE = [{"src": "10.0.0.5", "domain": "xkqzvptlmw84jd.example"},
          {"src": "10.0.0.5", "domain": "www.google.com"},
          {"src": "10.0.0.9", "domain": "updates.microsoft.com"}]

if __name__ == "__main__":
    rows = list(csv.DictReader(open(sys.argv[1]))) if len(sys.argv) > 1 else SAMPLE
    for f in analyse(rows):
        print(f"{f['severity']:6} {f['src']} {f['domain']} score={f['score']} "
              f"entropy={f['entropy']} ({'; '.join(f['reasons']) or 'looks human-typed'}) "
              f"(MITRE T1568.002)")
