# Beaconing detection

`beaconing.py` looks for hosts contacting the same destination at very
regular intervals - a classic malware command-and-control pattern
(ATT&CK T1071). It works on a CSV export (`timestamp,src,dst,dst_port`)
from a firewall, proxy or Zeek `conn.log`, so no packet capture is needed.

## How it decides

For each `(src, dst, dst_port)` group with at least 5 connections it
measures the gaps between connections and computes the coefficient of
variation (standard deviation / mean). A CV at or below 0.15 is flagged:
a scripted 60-second beacon sits near 0, while human browsing is bursty
and usually well above 0.5.

## Triage notes

- Legitimate regular traffic exists: NTP, software update checks,
  monitoring agents and mail polling all beacon by design. Allowlist
  known services before escalating.
- Check what the destination is (newly registered domain, rare ASN,
  no reverse DNS) and whether other hosts contact it.
- Correlate with DNS queries and TLS SNI for the same host and window.

## Run it

```bash
python beaconing.py sample_connections.csv
python -m pytest test_beaconing.py -q
```

All sample addresses are synthetic (RFC 5737 TEST-NET / private ranges).
