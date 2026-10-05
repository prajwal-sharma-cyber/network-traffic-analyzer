"""
Network traffic analyser for PCAP files (Wireshark / tcpdump captures).

Findings:
  PORT-SCAN       one source sending SYNs to many ports on a host           (T1046)
  DNS-TUNNEL      long, high-entropy DNS names / many unique sub-domains     (T1071.004, T1048)
  CLEARTEXT-CREDS FTP USER/PASS, HTTP Basic auth, Telnet                     (T1040 risk)
Plus a traffic summary: protocols, top talkers by bytes, top DNS names.

Credentials found in clear text are MASKED in the output - the point is to prove
they were exposed, not to collect them.

Usage:
    python src/traffic_analyzer.py                          # analyses data/sample.pcap
    python src/traffic_analyzer.py capture.pcap --report reports/traffic.md
"""

from __future__ import annotations

import argparse
import base64
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, rdpcap

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PCAP = PROJECT_ROOT / "data" / "sample.pcap"

SCAN_PORT_THRESHOLD = 20
DNS_LENGTH_THRESHOLD = 50
DNS_ENTROPY_THRESHOLD = 3.5
DNS_UNIQUE_SUBDOMAINS = 10


@dataclass
class Finding:
    check: str
    severity: str
    mitre: str
    detail: str


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def mask(secret: str) -> str:
    return secret[0] + "*" * (len(secret) - 2) + secret[-1] if len(secret) > 2 else "**"


def base_domain(name: str) -> str:
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def analyse(packets) -> dict:
    protocols: Counter = Counter()
    bytes_by_host: Counter = Counter()
    syn_targets: dict[tuple[str, str], set[int]] = defaultdict(set)
    open_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    dns_names: Counter = Counter()
    subdomains: dict[str, set[str]] = defaultdict(set)
    suspicious_dns: dict[str, list[str]] = defaultdict(list)
    findings: list[Finding] = []
    cleartext_seen: set[tuple] = set()

    for pkt in packets:
        if IP not in pkt:
            protocols["non-IP"] += 1
            continue
        ip = pkt[IP]
        bytes_by_host[ip.src] += len(pkt)

        if TCP in pkt:
            tcp = pkt[TCP]
            protocols["TCP"] += 1
            flags = str(tcp.flags)
            if flags == "S":
                syn_targets[(ip.src, ip.dst)].add(tcp.dport)
            elif flags == "SA":
                open_ports[(ip.dst, ip.src)].add(tcp.sport)

            if Raw in pkt:
                payload = bytes(pkt[Raw].load)
                key = (ip.src, ip.dst, tcp.dport)
                if tcp.dport == 21:
                    for cmd, value in re.findall(rb"^(USER|PASS) (\S+)", payload, re.M):
                        label = cmd.decode()
                        shown = value.decode() if label == "USER" else mask(value.decode())
                        findings.append(Finding("CLEARTEXT-CREDS", "High", "T1040",
                                                f"FTP {label} {shown} sent in clear text {ip.src} -> {ip.dst}"))
                match = re.search(rb"Authorization: Basic ([A-Za-z0-9+/=]+)", payload)
                if match:
                    user, _, password = base64.b64decode(match.group(1)).decode(errors="replace").partition(":")
                    findings.append(Finding("CLEARTEXT-CREDS", "High", "T1040",
                                            f"HTTP Basic auth user '{user}' password {mask(password)} over plain HTTP "
                                            f"{ip.src} -> {ip.dst}:{tcp.dport}"))
                if 23 in (tcp.dport, tcp.sport) and key not in cleartext_seen and tcp.dport == 23:
                    cleartext_seen.add(key)
                    findings.append(Finding("CLEARTEXT-CREDS", "High", "T1040",
                                            f"Telnet session {ip.src} -> {ip.dst} (everything, including the login, is unencrypted)"))
        elif UDP in pkt:
            protocols["UDP"] += 1
        elif ICMP in pkt:
            protocols["ICMP"] += 1

        if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
            protocols["DNS"] += 1
            name = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            dns_names[name] += 1
            domain = base_domain(name)
            sub = name[: -len(domain)].rstrip(".")
            subdomains[domain].add(sub)
            longest_label = max(name.split("."), key=len)
            if len(name) > DNS_LENGTH_THRESHOLD or entropy(longest_label) > DNS_ENTROPY_THRESHOLD:
                suspicious_dns[domain].append(name)

    for (src, dst), ports in syn_targets.items():
        if len(ports) >= SCAN_PORT_THRESHOLD:
            found_open = sorted(open_ports.get((src, dst), set()))
            findings.append(Finding("PORT-SCAN", "High", "T1046",
                                    f"{src} probed {len(ports)} ports on {dst}; open: {found_open or 'none'}"))

    for domain, names in suspicious_dns.items():
        if len(names) >= 3 or len(subdomains[domain]) >= DNS_UNIQUE_SUBDOMAINS:
            avg = sum(len(n) for n in names) / len(names)
            findings.append(Finding("DNS-TUNNEL", "High", "T1071.004",
                                    f"{len(subdomains[domain])} unique sub-domains of {domain}, "
                                    f"{len(names)} long/high-entropy (avg {avg:.0f} chars) - possible DNS tunnelling"))

    order = {"High": 0, "Medium": 1, "Low": 2}
    return {
        "packets": len(packets),
        "protocols": protocols,
        "top_talkers": bytes_by_host.most_common(5),
        "top_dns": dns_names.most_common(5),
        "findings": sorted(findings, key=lambda f: (order[f.severity], f.check)),
    }


def to_markdown(result: dict, source: str) -> str:
    lines = [f"# Traffic analysis: {source}", "", f"Packets: **{result['packets']}**", "",
             "## Findings", "", "| Severity | Check | ATT&CK | Detail |", "|---|---|---|---|"]
    lines += [f"| {f.severity} | {f.check} | {f.mitre} | {f.detail} |" for f in result["findings"]]
    lines += ["", "## Protocols", ""] + [f"- {p}: {c}" for p, c in result["protocols"].most_common()]
    lines += ["", "## Top talkers (bytes sent)", ""] + [f"- {h}: {b}" for h, b in result["top_talkers"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Find scans, DNS tunnelling and cleartext credentials in a PCAP.")
    parser.add_argument("pcap", nargs="?", type=Path, default=DEFAULT_PCAP)
    parser.add_argument("--report", type=Path, help="Write a Markdown report")
    args = parser.parse_args()

    if not args.pcap.exists():
        print(f"PCAP not found: {args.pcap}  (tip: python src/generate_pcap.py)")
        raise SystemExit(2)

    result = analyse(rdpcap(str(args.pcap)))
    print(f"{args.pcap.name}: {result['packets']} packets  |  "
          + "  ".join(f"{p} {c}" for p, c in result["protocols"].most_common()))
    print("\nTop talkers:  " + ", ".join(f"{h} ({b} B)" for h, b in result["top_talkers"]))
    print(f"\n{len(result['findings'])} finding(s):")
    for f in result["findings"]:
        print(f"  [{f.severity:6}] {f.check:16} {f.mitre:10} {f.detail}")

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(to_markdown(result, args.pcap.name), encoding="utf-8")
        print(f"\nReport -> {args.report}")


if __name__ == "__main__":
    main()
