

## DGA domain check

`dga_domain_detector.py` scores domains in a DNS CSV export for
domain-generation-algorithm traits — entropy, vowel ratio, digit ratio,
label length (ATT&CK T1568.002) — with every point explained so CDN
hostnames can be allowlisted instead of chased. Guide:
[`docs/dga-domains.md`](docs/dga-domains.md).

```bash
python dga_domain_detector.py sample_dns_domains.csv
python -m pytest test_dga_domain_detector.py
```

Sample output: `HIGH   10.0.0.5 xkqzvptlmw84jd.example score=70 entropy=3.81 (MITRE T1568.002)`
