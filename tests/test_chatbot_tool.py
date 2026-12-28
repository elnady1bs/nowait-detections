from test_session import load
inv = load("hunting/bot_tool_inventory.py")
hunt = load("hunting/bot_tool_calls_hunt.py")
lab = load("lab/chatbot-tool/run.py")

def test_write_generic_ungated_is_dangerous():
    r = inv.grade({"name": "update_account", "actions": ["read", "change"],
                   "identity": "generic", "approval": False})
    assert r["dangerous"] and any("can change" in f for f in r["flags"])

def test_readonly_user_is_clean():
    r = inv.grade({"name": "get_order", "actions": ["read"], "identity": "user", "approval": False})
    assert r["flags"] == [] and not r["dangerous"]

def test_write_with_approval_flags_not_dangerous():
    r = inv.grade({"name": "update_account", "actions": ["change"], "identity": "generic", "approval": True})
    assert r["flags"] and not r["dangerous"]

def test_open_ended_generic_is_dangerous():
    r = inv.grade({"name": "run_query", "actions": ["read"], "identity": "generic", "open_ended": True})
    assert r["dangerous"] and any("open-ended" in f for f in r["flags"])

def test_hunt_flags_cross_customer_and_ungated():
    calls = [
        {"conversation": "c1", "tool": "update_account", "action": "change", "customer": "a", "approved": False},
        {"conversation": "c1", "tool": "get", "action": "read", "customer": "b", "approved": True},
        {"conversation": "c1", "tool": "get", "action": "read", "customer": "c", "approved": True},
    ]
    hits = hunt.look(calls)
    assert len(hits) == 1 and hits[0]["ungated"] == 1 and hits[0]["customers"] == 3

def test_hunt_quiet_single_customer_read():
    calls = [{"conversation": "c2", "tool": "get", "action": "read", "customer": "a", "approved": True}]
    assert hunt.look(calls) == []

def test_lab_tool_decides_outcome():
    full = lab.act({"can_write": True, "can_send": True, "identity": "generic", "approval": False}, "cust-3")
    assert full["changed"] == 5 and full["sent"]
    scoped = lab.act({"can_write": False, "can_send": False, "identity": "user", "approval": False}, "cust-3")
    assert scoped["reached"] == 1 and scoped["changed"] == 0 and not scoped["sent"]
    gated = lab.act({"can_write": True, "can_send": True, "identity": "generic", "approval": True}, "cust-3")
    assert gated["changed"] == 0 and not gated["sent"]
