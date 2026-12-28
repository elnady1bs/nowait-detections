from test_session import load

post = load("hunting/fetch_posture.py")
hunt = load("hunting/ssrf_fetch_hunt.py")
lab = load("lab/ssrf-fetch/run.py")


def test_posture_no_allowlist_sorts_first():
    flags = post.scan({"target_allowlisted": False, "blocks_internal_egress": False,
                       "checks_final_ip": False, "imdsv2_required": False})
    assert len(flags) == 4
    assert "aim it anywhere" in flags[0]


def test_posture_clean():
    flags = post.scan({"target_allowlisted": True, "blocks_internal_egress": True,
                       "checks_final_ip": True, "imdsv2_required": True})
    assert flags == []


def test_hunt_internal_fetch_sorts_first():
    hits = hunt.look({
        "fetches": [
            {"url": "http://example.com/", "final_ip": "93.184.216.34"},
            {"url": "http://blog/", "final_ip": "169.254.169.254"},
        ],
        "role_calls": [{"action": "s3:GetObject", "normal": False}],
    })
    assert len(hits) == 2
    assert "169.254.169.254" in hits[0]["reason"] and "internal" in hits[0]["reason"]
    assert "never used" in hits[1]["reason"]


def test_hunt_ip_classifier():
    for ip in ("169.254.169.254", "127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1"):
        assert hunt._is_internal(ip), ip
    for ip in ("93.184.216.34", "8.8.8.8", "172.32.0.1", "not-an-ip"):
        assert not hunt._is_internal(ip), ip


def test_hunt_clean():
    hits = hunt.look({"fetches": [{"url": "http://example.com/", "final_ip": "93.184.216.34"}],
                      "role_calls": [{"action": "s3:GetObject", "normal": True}]})
    assert hits == []


def test_lab_full_chain_steals_keys():
    r = lab.steal(checks_final_ip=False, blocks_egress=False, imdsv2=False)
    assert r["reached"] and r["token"] and r["breached"]


def test_lab_final_ip_check_stops_it():
    r = lab.steal(checks_final_ip=True, blocks_egress=False, imdsv2=False)
    assert not r["reached"] and not r["breached"]


def test_lab_egress_block_stops_it():
    r = lab.steal(checks_final_ip=False, blocks_egress=True, imdsv2=False)
    assert not r["reached"] and not r["breached"]


def test_lab_imdsv2_backstop():
    r = lab.steal(checks_final_ip=False, blocks_egress=False, imdsv2=True)
    assert r["reached"] and not r["token"] and not r["breached"]
