from test_session import load
pa = load("hunting/preauth_disabled.py")
rq = load("hunting/asrep_requests.py")
lab = load("lab/asrep-roast/run.py")

def test_flag_via_uac_and_bool():
    assert pa.disabled({"userAccountControl": 0x400000})
    assert pa.disabled({"userAccountControl": 0x410200})  # flag plus others
    assert not pa.disabled({"userAccountControl": 0x200})
    assert pa.disabled({"preauth_required": False})
    assert not pa.disabled({"preauth_required": True})

def test_scan_puts_privileged_first():
    hits = pa.scan([
        {"name": "b", "preauth_required": False},
        {"name": "admin", "preauth_required": False, "privileged": True},
        {"name": "ok", "preauth_required": True},
    ])
    assert [h["name"] for h in hits] == ["admin", "b"]

def test_asrep_requests_flags_type0_and_enumeration():
    events = [{"account": "a", "pre_auth_type": 0, "src_ip": "10.0.0.5"},
              {"account": "b", "pre_auth_type": 2, "src_ip": "10.0.0.5"},
              {"account": "c", "pre_auth_type": 0, "src_ip": "10.0.0.5"},
              {"account": "d", "pre_auth_type": 0, "src_ip": "10.0.0.5"}]
    hits, by_src = rq.look(events)
    assert len(hits) == 3
    assert by_src["10.0.0.5"] == 3

def test_lab_crack_only_weak_preauth_disabled():
    assert lab.dc_reply("svc-normal") is None            # pre-auth required: nothing
    assert lab.crack(lab.dc_reply("svc-legacy"))          # weak + skipped: cracked
    assert lab.crack(lab.dc_reply("svc-managed")) is None  # skipped but managed: safe
