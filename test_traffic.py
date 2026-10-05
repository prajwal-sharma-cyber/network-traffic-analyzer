import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from scapy.all import DNS, DNSQR, IP, TCP, UDP  # noqa: E402

from generate_pcap import build  # noqa: E402
from traffic_analyzer import analyse, entropy, mask  # noqa: E402


def checks(result):
    return [f.check for f in result["findings"]]


def test_all_planted_activity_found():
    found = checks(analyse(build()))
    assert "PORT-SCAN" in found and "DNS-TUNNEL" in found
    assert found.count("CLEARTEXT-CREDS") >= 3


def test_passwords_are_masked():
    details = " ".join(f.detail for f in analyse(build())["findings"])
    assert "Summer2026!" not in details and "Password123" not in details


def test_normal_traffic_has_no_findings():
    pkts = [IP(src="10.0.0.5", dst="10.0.0.53") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="www.example.com"))
            for _ in range(20)]
    pkts += [IP(src="10.0.0.5", dst="192.0.2.80") / TCP(dport=443, flags="S") for _ in range(5)]
    assert analyse(pkts)["findings"] == []


def test_helpers():
    assert entropy("aaaa") == 0 and entropy("abcd") == 2
    assert mask("secret") == "s****t"
