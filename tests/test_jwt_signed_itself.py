import json
from test_session import load

audit = load("hunting/jwt_verifier_audit.py")
logs = load("hunting/forged_token_in_logs.py")
lab = load("lab/signed-itself/run.py")


def test_safe_verifier_is_clean():
    r = audit.grade({"name": "x", "verifies": True, "algorithms": ["RS256"],
                     "accept_none": False, "alg_from_header": False, "key_serves": ["RS256"]})
    assert r["flags"] == []


def test_unsafe_verifiers_flagged():
    rows = {r["name"]: r for r in audit.scan([
        {"name": "decode", "verifies": False},
        {"name": "none", "verifies": True, "accept_none": True, "algorithms": ["RS256"]},
        {"name": "header", "verifies": True, "alg_from_header": True},
        {"name": "confusion", "verifies": True, "algorithms": ["RS256"], "key_serves": ["RS256", "HS256"]},
        {"name": "no_pin", "verifies": True, "algorithms": []},
    ])}
    assert any("without verifying" in f for f in rows["decode"]["flags"])
    assert any("alg none" in f for f in rows["none"]["flags"])
    assert any("from the token header" in f for f in rows["header"]["flags"])
    assert any("confusion" in f for f in rows["confusion"]["flags"])
    assert any("pins no algorithm" in f for f in rows["no_pin"]["flags"])


def test_log_hunt_flags_none_and_unverified_and_unexpected():
    lines = [
        json.dumps({"alg": "RS256", "verified": True, "accepted": True, "sub": "ok"}),
        json.dumps({"alg": "none", "verified": False, "accepted": True, "sub": "a", "path": "/x"}),
        json.dumps({"alg": "RS256", "verified": False, "accepted": True, "sub": "b"}),
        json.dumps({"alg": "HS256", "verified": True, "accepted": True, "sub": "c"}),
        json.dumps({"alg": "none", "verified": False, "accepted": False, "sub": "blocked"}),
    ]
    whys = [h["why"] for h in logs.look(lines, "RS256")]
    assert any("alg none" in w for w in whys)
    assert any("without a verified signature" in w for w in whys)
    assert any("expected RS256" in w for w in whys)
    assert len(whys) == 3  # the genuine one and the blocked one are not flagged


def test_lab_naive_accepts_forgeries_strict_rejects():
    none_tok = lab.make_token("none", {"role": "admin"}, None)
    conf_tok = lab.make_token("HS256", {"role": "admin"}, lab.PUBLIC_KEY)
    genuine = lab.make_token("RS256", {"role": "user"}, lab.PRIVATE_KEY)
    # naive accepts both forgeries
    assert lab.naive_verify(none_tok) and lab.naive_verify(conf_tok)
    # strict rejects both forgeries, accepts the genuine
    assert not lab.strict_verify(none_tok) and not lab.strict_verify(conf_tok)
    assert lab.strict_verify(genuine)
