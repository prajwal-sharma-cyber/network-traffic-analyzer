from port_scan_fanout import analyse

def rows(src, hosts, port=22, size=60):
    return [{"src": src, "dst": f"10.0.1.{i}", "dst_port": port, "bytes": size}
            for i in range(1, hosts + 1)]

def test_host_fanout_flagged():
    f = analyse(rows("10.0.0.5", 12))
    assert len(f) == 1 and f[0]["dst_hosts"] == 12 and f[0]["mitre"] == "T1046"

def test_many_ports_one_host_flagged():
    data = [{"src": "10.0.0.6", "dst": "10.0.1.1", "dst_port": p, "bytes": 60}
            for p in range(1000, 1025)]
    assert analyse(data)[0]["dst_ports"] == 25

def test_normal_client_not_flagged():
    assert analyse(rows("10.0.0.9", 2, port=443, size=40000)) == []

def test_wide_scan_is_high():
    assert analyse(rows("10.0.0.7", 60))[0]["severity"] == "HIGH"
