# Network Traffic Analyzer

![tests](https://github.com/prajwal-sharma-cyber/network-traffic-analyzer/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A Python tool that reads packet captures (`.pcap` files from Wireshark or tcpdump) and finds the things a network security analyst looks for first: **port scans, DNS tunnelling and credentials sent in clear text**. Built with [Scapy](https://scapy.net/).

## How to access this project

**Who it's for:** Network/security analysts and learners practising Wireshark-style investigation on synthetic captures.

**You need:** Python 3.10+ and the packages in `requirements.txt` (Scapy).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/network-traffic-analyzer.git
cd network-traffic-analyzer
pip install -r requirements.txt
python src/generate_pcap.py
python src/traffic_analyzer.py
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

## What it detects

| Check | How | ATT&CK |
|---|---|---|
| Port scan | one source sends SYN packets to 20+ ports on a host; replies show which ports are open | T1046 |
| DNS tunnelling | long query names, high-entropy labels, many unique sub-domains under one domain | T1071.004 / T1048 |
| Cleartext credentials | FTP `USER`/`PASS`, HTTP `Authorization: Basic`, Telnet sessions (passwords are masked in output) | T1040 |
| Beaconing | same host contacting one destination at very regular intervals (low variation between gaps) | T1071 |
| Summary | protocol counts, top talkers by bytes, most-queried DNS names | - |

## Quick start

```bash
git clone https://github.com/prajwal-sharma-cyber/network-traffic-analyzer.git
cd network-traffic-analyzer
pip install -r requirements.txt

python src/generate_pcap.py                       # builds data/sample.pcap (338 packets)
python src/traffic_analyzer.py                    # analyse it
python src/traffic_analyzer.py data/sample.pcap --report reports/traffic.md
```

Open `data/sample.pcap` in **Wireshark** too, and try to find each finding by hand with filters such as `tcp.flags.syn==1 && tcp.flags.ack==0`, `dns.qry.name.len > 50`, `ftp` and `http.authorization`. Comparing the tool's output with what you see in Wireshark is the best way to learn both.

## Sample output

```text
sample.pcap: 338 packets  |  TCP 300  UDP 32  DNS 32  ICMP 6

6 finding(s):
  [High  ] CLEARTEXT-CREDS  T1040      FTP USER backup_admin sent in clear text 10.0.10.22 -> 10.0.20.21
  [High  ] CLEARTEXT-CREDS  T1040      FTP PASS S*********! sent in clear text 10.0.10.22 -> 10.0.20.21
  [High  ] CLEARTEXT-CREDS  T1040      HTTP Basic auth user 'admin' password P*********3 over plain HTTP 10.0.10.23 -> 10.0.20.30:80
  [High  ] CLEARTEXT-CREDS  T1040      Telnet session 10.0.10.24 -> 10.0.20.40 (everything, including the login, is unencrypted)
  [High  ] DNS-TUNNEL       T1071.004  14 unique sub-domains of exfil-cdn.example, 14 long/high-entropy (avg 71 chars) - possible DNS tunnelling
  [High  ] PORT-SCAN        T1046      198.51.100.66 probed 120 ports on 10.0.20.15; open: [22, 80, 111]
```

## Beaconing check

`beaconing.py` works on a CSV connection log (`timestamp,src,dst,dst_port` - a firewall, proxy or Zeek export) and flags hosts contacting one destination at very regular intervals, a classic malware C2 pattern. Human traffic is bursty; a scripted 60-second beacon is not. Background and triage notes: [`docs/beaconing.md`](docs/beaconing.md).

```bash
python beaconing.py sample_connections.csv
python -m pytest test_beaconing.py -q
```

## Capturing your own traffic (on your own network only)

```bash
# Linux / macOS - capture 2 minutes from your own machine
sudo tcpdump -i any -w my-capture.pcap -G 120 -W 1
python src/traffic_analyzer.py my-capture.pcap
```

On Windows, use Wireshark: Capture > Start, then File > Save As > `.pcap`.

Public practice captures are available from the Wireshark sample captures wiki and malware-traffic-analysis.net.

> Only capture traffic on networks you own or have written permission to monitor. Do not commit captures of real traffic to GitHub - they can contain passwords and personal data.

## How the DNS tunnelling check works

Normal names such as `www.example.com` are short and use readable words. Tunnelling tools encode data into sub-domains, producing names like `izbeyrjnfvcvqrkeirbe....t.exfil-cdn.example`. The analyser measures **Shannon entropy** (randomness) of the longest label and the number of unique sub-domains per domain. Either pattern alone can be innocent (CDNs and anti-virus lookups produce odd names), which is why both are reported with counts for an analyst to judge.

## Project structure

```text
network-traffic-analyzer/
├── data/sample.pcap           synthetic capture (regenerate with generate_pcap.py)
├── src/
│   ├── generate_pcap.py       builds the capture with planted activity
│   └── traffic_analyzer.py    the analyser
└── tests/test_traffic.py
```

## Ideas to extend it

- ~~Detect beaconing (connections at regular intervals to one host)~~ - done, see `beaconing.py`
- Flag self-signed or expired TLS certificates from handshakes
- Add a live mode with `scapy.sniff()` for your own lab network
- Export findings to the log-detection-engine project as JSON events

## Outbound volume check

`exfil_volume.py` aggregates bytes sent per source/destination pair in a
firewall/proxy/Zeek CSV export and flags unusually large outbound volumes
(100 MiB+, HIGH at 500 MiB+) — a possible data-exfiltration pattern
(ATT&CK T1048/T1041) that complements the beaconing check. Triage notes:
[`docs/exfil-volume.md`](docs/exfil-volume.md).

```bash
python exfil_volume.py sample_outbound.csv
python -m pytest test_exfil_volume.py
```

## DNS tunnelling check

`dns_tunnelling.py` flags registered domains whose DNS queries look like
data tunnelling — very long/high-entropy subdomain labels and a high
TXT/NULL share (ATT&CK T1071.004). Triage notes:
[`docs/dns-tunnelling.md`](docs/dns-tunnelling.md).

```bash
python dns_tunnelling.py sample_dns.csv
python -m pytest test_dns_tunnelling.py
```

## Port-scan fan-out check

`port_scan_fanout.py` flags one source fanning out to 10+ hosts or 20+
ports in a flow CSV export (ATT&CK T1046), with average bytes/flow to
separate tiny scan probes from real sessions. Guide:
[`docs/port-scan-fanout.md`](docs/port-scan-fanout.md).

```bash
python port_scan_fanout.py sample_fanout.csv
python -m pytest test_port_scan_fanout.py
```
Sample output: `MEDIUM 10.0.0.5 fan-out: 12 hosts, 1 ports, 12 host:port pairs, avg 60.0 bytes/flow (MITRE T1046)`
