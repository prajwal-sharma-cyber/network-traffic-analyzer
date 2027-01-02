# DGA domain detector

`dga_domain_detector.py` scores domains from a DNS export for
domain-generation-algorithm traits (MITRE ATT&CK T1568.002): high Shannon
entropy, a low vowel ratio, many digits and a long label. Every point is
explained, because CDN and cloud hostnames can look algorithmic too —
allowlist known-good infrastructure, then investigate the host behind any
HIGH domain (process, first-seen time, NXDOMAIN volume alongside it).

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/network-traffic-analyzer.git
cd network-traffic-analyzer
python dga_domain_detector.py sample_dns_domains.csv
python -m pytest test_dga_domain_detector.py
```

Sample output:
`HIGH   10.0.0.5 xkqzvptlmw84jd.example score=70 entropy=3.81 (high entropy 3.81; vowel ratio 0.00) (MITRE T1568.002)`
