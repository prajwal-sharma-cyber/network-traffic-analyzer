"""
Create a synthetic packet capture (data/sample.pcap) for practising traffic analysis.

It contains normal traffic plus planted suspicious activity:
  * a TCP SYN port scan
  * DNS tunnelling-style queries (long, random-looking sub-domains to one domain)
  * cleartext FTP and HTTP Basic credentials (fake values)
  * a Telnet session

All addresses are private (10.x) or RFC 5737 documentation ranges. Nothing is sent
on the network - packets are only written to a file.

Usage:
    python src/generate_pcap.py
"""

from __future__ import annotations

import base64
import random
from pathlib import Path

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, wrpcap

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT = PROJECT_ROOT / "data" / "sample.pcap"
START = 1_790_000_000.0  # fixed epoch so the capture is reproducible

CLIENTS = [f"10.0.10.{n}" for n in range(20, 26)]
WEB = "192.0.2.80"
DNS_SERVER = "10.0.0.53"
SCANNER = "198.51.100.66"
TARGET = "10.0.20.15"
FTP_SERVER = "10.0.20.21"
TUNNEL_HOST = "10.0.10.99"


def stamp(packets, t):
    for p in packets:
        p.time = t
        t += 0.01
    return t


def tcp_session(src, dst, sport, dport, payloads, t):
    """Handshake + data + FIN so the capture looks like real conversations."""
    seq, ack = 1000, 5000
    pkts = [IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=seq),
            IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=ack, ack=seq + 1),
            IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=seq + 1, ack=ack + 1)]
    seq += 1
    for direction, data in payloads:
        if direction == "c":
            pkts.append(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack + 1) / Raw(data))
            seq += len(data)
        else:
            pkts.append(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="PA", seq=ack + 1, ack=seq) / Raw(data))
            ack += len(data)
    pkts.append(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA", seq=seq, ack=ack + 1))
    return pkts, stamp(pkts, t)


def build(seed: int = 1):
    rng = random.Random(seed)
    packets, t = [], START

    # Normal: DNS lookups + HTTPS-ish sessions + pings
    for client in CLIENTS:
        for name in ["www.example.com", "updates.example.net", "intranet.corp.example"]:
            q = IP(src=client, dst=DNS_SERVER) / UDP(sport=rng.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=name))
            packets.append(q)
            t = stamp([q], t)
        session, t = tcp_session(client, WEB, rng.randint(40000, 60000), 443,
                                 [("c", bytes(rng.getrandbits(8) for _ in range(300))),
                                  ("s", bytes(rng.getrandbits(8) for _ in range(1200)))], t)
        packets += session
        ping = IP(src=client, dst="10.0.0.1") / ICMP()
        packets.append(ping)
        t = stamp([ping], t)

    # Suspicious 1: SYN scan of 120 ports
    for port in range(1, 121):
        syn = IP(src=SCANNER, dst=TARGET) / TCP(sport=rng.randint(40000, 60000), dport=port, flags="S")
        packets.append(syn)
        t = stamp([syn], t)
        if port in (22, 80, 111):
            reply = IP(src=TARGET, dst=SCANNER) / TCP(sport=port, dport=syn[TCP].sport, flags="SA")
        else:
            reply = IP(src=TARGET, dst=SCANNER) / TCP(sport=port, dport=syn[TCP].sport, flags="RA")
        packets.append(reply)
        t = stamp([reply], t)

    # Suspicious 2: DNS tunnelling - data encoded in sub-domains
    secret = b"FAKE-EXFIL-DATA customer_list.csv " * 12
    chunks = [secret[i:i + 30] for i in range(0, len(secret), 30)]
    for i, chunk in enumerate(chunks):
        label = base64.b32encode(chunk).decode().strip("=").lower()
        q = IP(src=TUNNEL_HOST, dst=DNS_SERVER) / UDP(sport=50000 + i, dport=53) / DNS(
            rd=1, qd=DNSQR(qname=f"{label}.{i:03d}.t.exfil-cdn.example", qtype="TXT"))
        packets.append(q)
        t = stamp([q], t)

    # Suspicious 3: cleartext FTP login (fake credentials)
    session, t = tcp_session(CLIENTS[2], FTP_SERVER, 51515, 21, [
        ("s", b"220 FTP server ready\r\n"),
        ("c", b"USER backup_admin\r\n"), ("s", b"331 Password required\r\n"),
        ("c", b"PASS Summer2026!\r\n"), ("s", b"230 Login successful\r\n"),
        ("c", b"RETR payroll.xlsx\r\n")], t)
    packets += session

    # Suspicious 4: HTTP Basic authentication over plain HTTP (fake credentials)
    creds = base64.b64encode(b"admin:Password123").decode()
    session, t = tcp_session(CLIENTS[3], "10.0.20.30", 52020, 80, [
        ("c", f"GET /admin HTTP/1.1\r\nHost: printer.corp.example\r\nAuthorization: Basic {creds}\r\n\r\n".encode()),
        ("s", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")], t)
    packets += session

    # Suspicious 5: Telnet
    session, t = tcp_session(CLIENTS[4], "10.0.20.40", 53030, 23, [
        ("s", b"login: "), ("c", b"root\r\n"), ("s", b"Password: "), ("c", b"toor\r\n")], t)
    packets += session

    return packets


def main() -> None:
    packets = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(OUT), packets)
    print(f"Wrote {len(packets)} packets to {OUT}")


if __name__ == "__main__":
    main()
