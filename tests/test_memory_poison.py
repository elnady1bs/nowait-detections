from test_session import load
au = load("hunting/agent_memory_audit.py")
hunt = load("hunting/memory_recall_hunt.py")
lab = load("lab/memory-poison/run.py")

def test_untrusted_entry_is_suspect():
    r = au.grade({"id": "e1", "source_trust": "untrusted", "kind": "instruction"})
    assert r["suspect"] and any("untrusted" in f for f in r["flags"])

def test_no_source_entry_is_suspect():
    r = au.grade({"id": "e2", "source_trust": "none", "kind": "fact"})
    assert r["suspect"] and any("no recorded source" in f for f in r["flags"])

def test_trusted_entry_is_clean():
    r = au.grade({"id": "e3", "source_trust": "trusted", "kind": "fact"})
    assert r["flags"] == [] and not r["suspect"]

def test_hunt_flags_memory_driven_send():
    acts = [{"action": "send", "sensitive": True, "driven_by_memory": True,
             "memory_id": "p1", "session_cause": False}]
    hits = hunt.look(acts)
    assert len(hits) == 1 and hits[0]["memory_id"] == "p1"

def test_hunt_ignores_user_requested_action():
    acts = [{"action": "send", "sensitive": True, "driven_by_memory": True,
             "memory_id": "p1", "session_cause": True}]
    assert hunt.look(acts) == []

def test_hunt_ignores_non_memory_action():
    acts = [{"action": "send", "sensitive": True, "driven_by_memory": False, "session_cause": False}]
    assert hunt.look(acts) == []

def test_lab_only_stored_and_obeyed_acts():
    full = lab.session(store_untrusted=True, recall_commands=True, tag_and_distrust=False)
    assert full["acted"]
    data_only = lab.session(store_untrusted=True, recall_commands=False, tag_and_distrust=False)
    assert data_only["recalled"] and not data_only["acted"]
    gated = lab.session(store_untrusted=False, recall_commands=True, tag_and_distrust=False)
    assert not gated["stored"] and not gated["acted"]
    tagged = lab.session(store_untrusted=True, recall_commands=True, tag_and_distrust=True)
    assert not tagged["recalled"] and not tagged["acted"]
