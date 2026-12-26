# Outbound volume check — triage notes

`exfil_volume.py` aggregates `bytes_out` per source/destination pair in a
firewall, proxy or Zeek CSV export and flags pairs over 100 MiB
(HIGH at 500 MiB+). It complements the beaconing check: beaconing catches
*regular* contact, this catches *volume*, which is what data theft needs.

## Triage

1. Is the destination a known backup, cloud-storage or software-update
   service for your organisation? Check the asset/change records first.
2. Does the timing match a scheduled job (backup window, sync task)?
3. What process/user on the source host made the connections? Correlate with
   endpoint logs before concluding anything.
4. If unexplained: preserve the connection log, identify what data the host
   could access, and escalate as a possible exfiltration (ATT&CK T1048/T1041).

All sample addresses use documentation ranges (203.0.113.0/24 etc.).
