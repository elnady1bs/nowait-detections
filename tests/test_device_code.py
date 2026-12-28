from test_session import load
pol = load("hunting/device_code_policy.py")
sign = load("hunting/device_code_signins.py")
lab = load("lab/device-code/run.py")

def test_open_flow_is_dangerous():
    r = pol.grade({"name": "t1", "device_code_blocked": False})
    assert r["dangerous"] and any("NOT blocked" in f for f in r["flags"])

def test_blocked_within_cap_is_clean():
    r = pol.grade({"name": "ok", "device_code_blocked": True, "exception_count": 4, "max_exception": 10})
    assert r["flags"] == [] and not r["dangerous"]

def test_oversized_exception_flags_not_dangerous():
    r = pol.grade({"name": "t2", "device_code_blocked": True, "exception_count": 50, "max_exception": 10})
    assert r["flags"] and not r["dangerous"]

def test_signin_flags_untrusted_country():
    evs = [{"user": "a@x", "event": "signin", "auth_method": "device_code", "country": "RU"}]
    hits = sign.look(evs, ["US", "GB"])
    assert len(hits) == 1 and "RU" in hits[0]["reason"]

def test_signin_flags_new_device_after_device_code():
    evs = [
        {"user": "a@x", "event": "signin", "auth_method": "device_code", "country": "US"},
        {"user": "a@x", "event": "device_registered"},
    ]
    hits = sign.look(evs, ["US"])
    assert any("new device" in h["reason"] for h in hits)

def test_signin_trusted_country_no_device_no_hit():
    evs = [{"user": "a@x", "event": "signin", "auth_method": "device_code", "country": "US"}]
    assert sign.look(evs, ["US"]) == []

def test_signin_non_device_code_ignored():
    evs = [{"user": "a@x", "event": "signin", "auth_method": "password", "country": "RU"}]
    assert sign.look(evs, ["US"]) == []

def test_lab_block_stops_before_user():
    blocked = lab.attempt(flow_blocked=True, trusted_only=False, entry_country="RU", trusted_countries=["US"], short_tokens=False)
    assert not blocked["started"] and not blocked["token"]
    open_ = lab.attempt(flow_blocked=False, trusted_only=False, entry_country="RU", trusted_countries=["US"], short_tokens=False)
    assert open_["token"]
    trusted = lab.attempt(flow_blocked=False, trusted_only=True, entry_country="RU", trusted_countries=["US"], short_tokens=False)
    assert trusted["started"] and not trusted["token"]
