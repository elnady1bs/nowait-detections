from test_session import load
diff = load("hunting/api_field_diff.py")
hunt = load("hunting/api_harvest_hunt.py")
lab = load("lab/api-fields/run.py")

def test_returned_but_hidden_is_flagged():
    r = diff.grade({"path": "GET /users/{id}", "returns": ["name", "email", "risk_flag"], "shows": ["name"]})
    assert r["dangerous"] and any("never shows" in f for f in r["flags"])

def test_accepted_but_not_offered_is_flagged():
    r = diff.grade({"path": "PATCH /users/{id}", "accepts": ["name", "role"], "offers": ["name"]})
    assert r["dangerous"] and any("never offers" in f for f in r["flags"])

def test_matching_endpoint_is_clean():
    r = diff.grade({"path": "GET /ok", "returns": ["name", "city"], "shows": ["name", "city"],
                    "accepts": ["name"], "offers": ["name"]})
    assert r["flags"] == [] and not r["dangerous"]

def test_hunt_flags_harvest():
    calls = [{"caller": "u1", "action": "read", "object_id": i} for i in range(25)]
    hits = hunt.look(calls)
    assert len(hits) == 1 and hits[0]["reads"] == 25

def test_hunt_flags_mass_assignment():
    calls = [{"caller": "u2", "action": "write", "object_id": 1, "extra_fields": ["role"]}]
    hits = hunt.look(calls)
    assert len(hits) == 1 and hits[0]["overwrites"] == 1 and any("role" in r for r in hits[0]["reasons"])

def test_hunt_quiet_few_reads_no_extra():
    calls = [{"caller": "u3", "action": "read", "object_id": 1},
             {"caller": "u3", "action": "write", "object_id": 1, "extra_fields": []}]
    assert hunt.look(calls) == []

def test_lab_allow_list_trims_and_ignores():
    assert lab.respond(lab.RECORD, lab.SHOWN) == {"name": "Sam", "city": "Cairo"}
    assert "risk_flag" in lab.respond(lab.RECORD, None)
    r = dict(lab.RECORD)
    written = lab.update(r, {"city": "Giza", "role": "admin"}, ["name", "city"])
    assert "role" not in written and r.get("role") is None
    r2 = dict(lab.RECORD)
    lab.update(r2, {"role": "admin"}, None)
    assert r2.get("role") == "admin"
