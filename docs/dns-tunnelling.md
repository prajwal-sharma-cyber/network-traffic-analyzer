# DNS tunnelling check

`dns_tunnelling.py` scores each registered domain in a DNS query CSV
(`src_ip,domain,query_type`) for tunnelling indicators (ATT&CK T1071.004
Application Layer Protocol: DNS, T1048.003 Exfiltration Over Unencrypted
Non-C2 Protocol):

- labels of 40+ characters (data smuggled in the subdomain),
- long labels with Shannon entropy >= 4.0 (encoded-looking),
- 50%+ TXT/NULL queries across 10+ queries (TXT carries the most data).

## How to access / run

```bash
git clone https://github.com/prajwal-sharma-cyber/network-traffic-analyzer
cd network-traffic-analyzer
python dns_tunnelling.py sample_dns.csv
python -m pytest test_dns_tunnelling.py
```

Sample output:

```text
[HIGH] example.net score=100 queries=12: 12 label(s) >= 40 chars (longest 49); 12 high-entropy label(s) (encoded-looking); 12/12 TXT/NULL queries
```

## Triage notes

A flag is a lead, not proof: CDNs, DNS-over-HTTPS discovery, anti-spam
DNSBL lookups and some AV telemetry use long encoded labels. Check the
source host, process, query volume over time, and whether the domain is
newly registered before escalating. All sample data is synthetic.
