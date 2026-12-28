from test_session import load
sc = load("hunting/default_sa_editor.py")
hunt = load("hunting/project_takeover_hunt.py")
lab = load("lab/default-editor/run.py")

def test_default_sa_with_editor_and_vm_escalates():
    r = sc.grade({"id": "prod", "bindings": [
        {"role": "roles/editor", "members": ["serviceAccount:123-compute@developer.gserviceaccount.com"]}],
        "vms": [{"name": "web-1", "serviceAccount": "123-compute@developer.gserviceaccount.com"}]})
    assert r["escalates"] and any("holds a broad role" in f for f in r["flags"])

def test_named_account_is_clean():
    r = sc.grade({"id": "ok", "bindings": [
        {"role": "roles/editor", "members": ["serviceAccount:web-sa@my-proj.iam.gserviceaccount.com"]}],
        "vms": [{"name": "web-1", "serviceAccount": "web-sa@my-proj.iam.gserviceaccount.com"}]})
    assert r["flags"] == [] and not r["escalates"]

def test_default_sa_with_editor_but_no_vm_flags_not_escalates():
    r = sc.grade({"id": "p", "bindings": [
        {"role": "roles/editor", "members": ["serviceAccount:123-compute@developer.gserviceaccount.com"]}],
        "vms": []})
    assert r["flags"] and not r["escalates"]

def test_is_default_sa_matches_managed_suffixes():
    assert sc.is_default_sa("serviceAccount:9-compute@developer.gserviceaccount.com")
    assert sc.is_default_sa("my-proj@appspot.gserviceaccount.com")
    assert not sc.is_default_sa("web-sa@my-proj.iam.gserviceaccount.com")

def test_hunt_flags_key_creation_as_durable():
    events = [
        {"principal": "123-compute@developer.gserviceaccount.com", "method": "google.iam.admin.v1.CreateServiceAccountKey"},
        {"principal": "123-compute@developer.gserviceaccount.com", "method": "compute.instances.list"},
    ]
    hits = hunt.look(events)
    assert len(hits) == 1 and hits[0]["durable"]

def test_hunt_flags_enumeration_burst():
    evs = [{"principal": "sa-x", "method": m} for m in
           ["compute.instances.list", "storage.buckets.list", "iam.serviceAccounts.list",
            "compute.instances.get", "resourcemanager.projects.getIamPolicy"]]
    hits = hunt.look(evs)
    assert len(hits) == 1 and hits[0]["enum"] >= 5 and not hits[0]["durable"]

def test_hunt_quiet_log_no_hits():
    evs = [{"principal": "sa-x", "method": "compute.instances.list"}]
    assert hunt.look(evs) == []

def test_lab_identity_decides_outcome():
    assert lab.foothold("default", False)["owned_project"] is True
    assert lab.foothold("named", False)["owned_project"] is False
    assert lab.foothold("default", True)["token"] is False
