from test_session import load
au = load("hunting/pwn_request_audit.py")
hunt = load("hunting/ci_egress_hunt.py")
lab = load("lab/pwn-request/run.py")

def test_pwn_request_shape_is_dangerous():
    r = au.grade({"name": "release", "trigger": "pull_request_target",
                  "checks_out_pr_head": True, "has_secrets": True})
    assert r["dangerous"] and r["flags"]

def test_plain_pull_request_is_clean():
    r = au.grade({"name": "test", "trigger": "pull_request",
                  "checks_out_pr_head": True, "has_secrets": False})
    assert r["flags"] == [] and not r["dangerous"]

def test_target_without_secrets_flags_not_dangerous():
    r = au.grade({"name": "label", "trigger": "pull_request_target",
                  "checks_out_pr_head": True, "has_secrets": False, "write_token": False})
    assert r["flags"] and not r["dangerous"]

def test_egress_flags_offlist_destination():
    evs = [{"job": "build", "action": "egress", "destination": "evil.example"}]
    hits = hunt.look(evs, ["registry.npmjs.org", "github.com"])
    assert len(hits) == 1 and "evil.example" in hits[0]["reason"]

def test_egress_flags_secret_print():
    evs = [{"job": "build", "action": "print", "secret_shaped": True}]
    hits = hunt.look(evs, ["github.com"])
    assert any("secret-shaped" in h["reason"] for h in hits)

def test_egress_allows_listed_destination():
    evs = [{"job": "build", "action": "egress", "destination": "github.com"}]
    assert hunt.look(evs, ["github.com"]) == []

def test_lab_setups():
    full = lab.run_pr_code(trigger="pull_request_target", checks_out_pr=True, split=False, approved=True, token_write=True)
    assert full["stole"] and full["wrote"]
    pr = lab.run_pr_code(trigger="pull_request", checks_out_pr=True, split=False, approved=True, token_write=False)
    assert pr["ran"] and pr["stole"] is None
    split = lab.run_pr_code(trigger="pull_request_target", checks_out_pr=True, split=True, approved=True, token_write=False)
    assert split["ran"] and split["stole"] is None
    pending = lab.run_pr_code(trigger="pull_request_target", checks_out_pr=True, split=False, approved=False, token_write=True)
    assert not pending["ran"]

def test_lab_readonly_stops_write_not_read():
    r = lab.run_pr_code(trigger="pull_request_target", checks_out_pr=True, split=False, approved=True, token_write=False)
    assert r["stole"] and not r["wrote"]
