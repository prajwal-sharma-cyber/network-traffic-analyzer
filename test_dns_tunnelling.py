from dns_tunnelling import analyse, entropy, registered

def rows(domain, n, qtype="A", label="www"):
    return [{"src_ip": "10.0.0.5", "domain": f"{label}.{domain}", "query_type": qtype} for _ in range(n)]

def test_normal_traffic_quiet():
    assert analyse(rows("example.com", 20)) == []

def test_long_high_entropy_txt_flagged_high():
    label = "aGVsbG9Xb3JsZEhlbGxvV29ybGRIZWxsb1dvcmxkSGVsbG8xMjM0"
    data = [{"src_ip": "10.0.0.9", "domain": f"{label}.tunnel.example.net", "query_type": "TXT"} for _ in range(12)]
    f = analyse(data)
    assert f and f[0]["level"] == "HIGH" and f[0]["domain"] == "example.net"

def test_entropy_and_registered():
    assert entropy("aaaa") == 0.0
    assert entropy("abcd") == 2.0
    assert registered("a.b.Example.COM.") == "example.com"

def test_few_txt_not_flagged():
    assert analyse(rows("example.org", 3, qtype="TXT")) == []
