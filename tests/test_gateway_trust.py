from test_session import load
au = load("hunting/service_authz_audit.py")
hunt = load("hunting/gateway_skip_hunt.py")
lab = load("lab/gateway-trust/run.py")

def test_trusting_service_is_dangerous():
    r = au.grade({"name": "billing", "has_privileged": True, "checks_caller": False, "requires_gateway_stamp": False})
    assert r["dangerous"] and r["flags"]

def test_service_that_checks_caller_is_clean():
    r = au.grade({"name": "orders", "has_privileged": True, "checks_caller": True})
    assert r["flags"] == [] and not r["dangerous"]

def test_stamp_only_flags_but_not_dangerous():
    r = au.grade({"name": "user", "has_privileged": True, "checks_caller": False, "requires_gateway_stamp": True})
    assert r["flags"] and not r["dangerous"]

def test_hunt_flags_privileged_without_stamp():
    calls = [{"service": "billing", "function": "admin_export", "privileged": True, "gateway_stamped": False, "source": "pod-x"}]
    hits = hunt.look(calls)
    assert len(hits) == 1 and hits[0]["service"] == "billing"

def test_hunt_ignores_stamped_privileged():
    calls = [{"service": "billing", "function": "admin_export", "privileged": True, "gateway_stamped": True, "source": "gateway"}]
    assert hunt.look(calls) == []

def test_lab_only_service_check_refuses_direct():
    direct = {"function": "admin_export", "caller": None, "authorized": False, "peer": "attacker"}
    assert lab.service(direct, checks_caller=False, requires_identity=False, allowed_peers=None)["ran"]
    assert not lab.service(direct, checks_caller=True, requires_identity=False, allowed_peers=None)["ran"]
    assert not lab.service(direct, checks_caller=False, requires_identity=True, allowed_peers=None)["ran"]

def test_lab_mtls_blocks_outside_peer():
    direct = {"function": "admin_export", "caller": None, "authorized": False, "peer": "attacker"}
    r = lab.service(direct, checks_caller=False, requires_identity=False, allowed_peers={"gateway"})
    assert not r["reached"]

def test_lab_compromised_peer_still_within_rights():
    peer = {"function": "admin_export", "caller": "orders-svc", "authorized": True, "peer": "orders-svc"}
    r = lab.service(peer, checks_caller=True, requires_identity=True, allowed_peers={"gateway", "orders-svc"})
    assert r["ran"]
