from dga_domain_detector import score_domain, analyse, SAMPLE

def test_dga_like_domain_is_high():
    f = score_domain("xkqzvptlmw84jd.example")
    assert f["severity"] == "HIGH" and f["score"] >= 70 and f["reasons"]

def test_human_domain_is_low():
    assert score_domain("www.google.com")["severity"] == "LOW"

def test_analyse_sorts_worst_first():
    out = analyse(SAMPLE)
    assert out[0]["domain"].startswith("xkqz") and out[0]["src"] == "10.0.0.5"

def test_empty_domain_rows_skipped():
    assert analyse([{"src": "10.0.0.1", "domain": ""}]) == []
