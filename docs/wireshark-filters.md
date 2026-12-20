# Wireshark filters for the detections in this project

Use these to manually verify what `traffic_analyzer.py` reports in a capture:

| Detection | Display filter |
|---|---|
| Port scan (many SYNs, few completions) | `tcp.flags.syn==1 && tcp.flags.ack==0` then Statistics → Conversations |
| DNS tunnelling (long/high-entropy labels) | `dns.qry.name.len > 50` |
| Cleartext credentials (FTP) | `ftp.request.command == "PASS"` |
| Cleartext credentials (HTTP Basic) | `http.authorization` |
| Cleartext Telnet | `tcp.port == 23` |
| Suspicious DNS volume per host | `dns` then Statistics → Endpoints |

Tip: follow the TCP stream (`Follow → TCP Stream`) to confirm context before
escalating — a scanner, a misconfigured app and an attacker can look similar
in a single packet.
