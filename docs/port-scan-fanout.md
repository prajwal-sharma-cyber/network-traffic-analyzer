# Port-scan fan-out detector (T1046)

`port_scan_fanout.py` groups exported flow records by source and flags
fan-out: one source touching 10+ destination hosts or 20+ destination
ports, with average bytes per flow as context (scans are usually tiny
flows). 50+ host:port pairs escalates to HIGH. Defensive and offline —
it reads a CSV export, it never probes anything.

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/network-traffic-analyzer.git
cd network-traffic-analyzer
python3 port_scan_fanout.py sample_fanout.csv
python3 -m pytest test_port_scan_fanout.py -q
```
Sample output:
`MEDIUM 10.0.0.5 fan-out: 12 hosts, 1 ports, 12 host:port pairs, avg 60.0 bytes/flow (MITRE T1046)`

Triage: confirm whether the source is an authorised scanner or asset
inventory tool, check what answered (open ports found), and look for
follow-on logon attempts from the same source. MITRE ATT&CK T1046
(Network Service Discovery).
