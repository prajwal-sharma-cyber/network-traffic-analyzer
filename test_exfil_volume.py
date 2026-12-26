from exfil_volume import find_large_transfers

def rows(*tuples):
    return [{"timestamp": "2026-12-26T10:00:00", "src": s, "dst": d, "bytes_out": str(b)}
            for s, d, b in tuples]

def test_flags_destination_over_threshold():
    f = find_large_transfers(rows(("10.0.0.5", "203.0.113.9", 150 * 1024 * 1024)))
    assert len(f) == 1 and f[0]["dst"] == "203.0.113.9"

def test_aggregates_many_small_connections():
    f = find_large_transfers(rows(*[("10.0.0.5", "203.0.113.9", 20 * 1024 * 1024)] * 6))
    assert len(f) == 1 and f[0]["connections"] == 6

def test_normal_browsing_not_flagged():
    assert find_large_transfers(rows(("10.0.0.5", "203.0.113.9", 2 * 1024 * 1024))) == []

def test_very_large_transfer_is_high():
    f = find_large_transfers(rows(("10.0.0.5", "203.0.113.9", 600 * 1024 * 1024)))
    assert f[0]["severity"] == "HIGH"

def test_malformed_rows_skipped():
    bad = [{"src": "10.0.0.5", "dst": "203.0.113.9", "bytes_out": "n/a"}]
    assert find_large_transfers(bad) == []
