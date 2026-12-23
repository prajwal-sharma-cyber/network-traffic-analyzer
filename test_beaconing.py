from beaconing import detect_beaconing, load_connections, parse_time


def rows(times, src="10.0.0.5", dst="198.51.100.9", port="443"):
    return [{"timestamp": str(t), "src": src, "dst": dst, "dst_port": port}
            for t in times]


def test_regular_beacon_flagged():
    findings = detect_beaconing(rows([0, 60, 121, 180, 240, 301]))
    assert len(findings) == 1
    assert findings[0]["mean_interval_s"] == 60.2
    assert findings[0]["severity"] in ("High", "Medium")


def test_irregular_browsing_not_flagged():
    assert detect_beaconing(rows([0, 17, 400, 430, 1500, 1510, 4000])) == []


def test_too_few_connections_not_flagged():
    assert detect_beaconing(rows([0, 60, 120])) == []


def test_sample_file_flags_only_the_beacon():
    findings = detect_beaconing(load_connections("sample_connections.csv"))
    assert len(findings) == 1
    assert findings[0]["dst"] == "198.51.100.66"


def test_parse_time_iso_and_epoch():
    assert parse_time("60") == 60.0
    assert parse_time("1970-01-01T00:01:00Z") == 60.0
