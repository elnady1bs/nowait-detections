from test_session import load
au = load("hunting/ingress_controller_audit.py")
hunt = load("hunting/ingress_token_hunt.py")
lab = load("lab/ingress-config/run.py")

def test_cluster_wide_secrets_is_dangerous():
    r = au.grade({"name": "c1", "version": "1.12.1", "min_patched": "1.12.1",
                  "admission_reach": "api-server", "secret_scope": "cluster"})
    assert r["dangerous"] and any("cluster-wide" in f for f in r["flags"])

def test_unpatched_and_reachable_is_dangerous():
    r = au.grade({"name": "c2", "version": "1.11.0", "min_patched": "1.12.1",
                  "admission_reach": "pod-network", "secret_scope": "scoped"})
    assert r["dangerous"] and any("unpatched" in f for f in r["flags"])

def test_hardened_controller_is_clean():
    r = au.grade({"name": "ok", "version": "1.12.1", "min_patched": "1.12.1",
                  "admission_reach": "api-server", "secret_scope": "scoped"})
    assert r["flags"] == [] and not r["dangerous"]

def test_version_compare():
    assert au._ver("1.11.0") < au._ver("1.12.1")
    assert au._ver("v1.12.1") == au._ver("1.12.1")

def test_hunt_flags_cross_namespace_secret_read():
    sa = "system:serviceaccount:ingress-nginx:ingress-nginx"
    evs = [{"user": sa, "verb": "list", "resource": "secrets", "namespace": n}
           for n in ("default", "payments", "identity")]
    r = hunt.look(evs, sa)
    assert r["reasons"] and r["namespaces"] == 3

def test_hunt_flags_workload_creation():
    sa = "system:serviceaccount:ingress-nginx:ingress-nginx"
    evs = [{"user": sa, "verb": "create", "resource": "pods", "namespace": "default"}]
    r = hunt.look(evs, sa)
    assert r["workloads"] == 1 and r["reasons"]

def test_hunt_quiet_normal_reads():
    sa = "system:serviceaccount:ingress-nginx:ingress-nginx"
    evs = [{"user": sa, "verb": "get", "resource": "secrets", "namespace": "ingress-nginx"}]
    assert hunt.look(evs, sa)["reasons"] == []

def test_lab_scope_decides_blast():
    full = lab.attempt(patched=False, admission_reach="pod-network", secret_scope="cluster")
    assert full["ran"] and full["secrets_read"] == 4
    scoped = lab.attempt(patched=False, admission_reach="pod-network", secret_scope="scoped")
    assert scoped["ran"] and scoped["secrets_read"] == 1
    walled = lab.attempt(patched=False, admission_reach="api-server", secret_scope="cluster")
    assert not walled["reached"]
    patched = lab.attempt(patched=True, admission_reach="pod-network", secret_scope="cluster")
    assert patched["reached"] and not patched["ran"]
