import json, os, pathlib, sys
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent; SAMPLE = ROOT / "tests/samples/k8s_audit.jsonl"
reach, audit = load("hunting/pod_reach.py"), load("hunting/cluster_audit_story.py")
m = lambda kind, name, ns=None, **k: {"kind": kind, "metadata": {"name": name, **({"namespace": ns} if ns else {}), **k.pop("meta", {})}, **k}
bind = lambda kind, name, role, acc, ns=None, rk="ClusterRole": m(kind, name, ns, roleRef={"kind": rk, "name": role}, subjects=[{"kind": "ServiceAccount", "name": acc[1], "namespace": acc[0]}])
pod = lambda name, ns, acc, node="n1", **s: m("Pod", name, ns, spec={"serviceAccountName": acc, "nodeName": node, "containers": [{"name": "c"}], **s}, status={"phase": "Running"})
SA = [m("ServiceAccount", a, n) for n, a in (("shop", "web"), ("shop", "release-bot"), ("shop", "quiet"), ("ops", "cert"))]
BASE = [m("Namespace", "ops"), *SA, m("Role", "web", "shop", rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]), m("ClusterRole", "release", rules=[{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]),
        bind("RoleBinding", "web", "web", ("shop", "web"), "shop", "Role"), bind("ClusterRoleBinding", "r", "release", ("shop", "release-bot")), bind("ClusterRoleBinding", "c", "release", ("ops", "cert")), pod("web-1", "shop", "web"), pod("cert-1", "ops", "cert"), pod("quiet-1", "shop", "quiet", "n2", automountServiceAccountToken=False)]


def test_reach():
    x = {r["pod"]: r for r in reach.look([m("Namespace", "shop"), *BASE])}; w = x["shop/web-1"]
    assert w["ways"] == ["to a stronger account: shop/release-bot", "to the node: it may start a pod with the disk of the node"] and w["neighbours"] == ["ops/cert-1"]
    assert not x["shop/quiet-1"]["token"] and x["ops/cert-1"]["rights"] == [("reads secrets", "the whole cluster")]
    safe = m("Namespace", "shop", meta={"labels": {"pod-security.kubernetes.io/enforce": "baseline"}}); y = {r["pod"]: r for r in reach.look([safe, *BASE])}
    assert y["shop/web-1"]["ways"] == ["to a stronger account: shop/release-bot"]  # the level closes one way and leaves the other


def test_rules_of_rights():
    g = lambda *r: reach.grants([dict(zip(("apiGroups", "resources", "verbs", "resourceNames"), x)) for x in r], "", "secrets", "get list")
    assert g(([""], ["secrets"], ["get"])) == "all" and g(([""], ["secrets"], ["get"], ["one"])) == "named" and g((["*"], ["*"], ["*"])) == "all" and not g((["apps"], ["secrets"], ["get"])) and not g(([""], ["secrets"], ["create"]))


def test_audit_story_with_a_real_log():
    s = audit.stories(audit.read(SAMPLE)); a, b = s["shop-1/web"], s["shop-2/web"]
    assert a["sure"] and a["asked"] == 1 and a["host"] == ["shop-1/node-collector"] and ("shop-1/report-job", "shop-1/release-bot") in a["lent"] and a["pods"] == {"web-1"} and a["refused"] >= 1
    assert b["sure"] and not b["host"] and b["lent"]  # baseline refused the collector, the stronger account was still lent
    assert s["shop-1/release-bot"]["secrets"] >= 1


@pytest.mark.parametrize("name,event,want", [
    ("k8s_account_starts_pod_with_node_disk.yml", {"verb": "create", "objectRef.resource": "pods", "user.username": "system:serviceaccount:shop:web", "requestObject": '{"spec":{"volumes":[{"hostPath":{"path":"/"}}]}}'}, True),
    ("k8s_account_starts_pod_with_node_disk.yml", {"verb": "create", "objectRef.resource": "pods", "user.username": "system:serviceaccount:shop:web", "requestObject": '{"spec":{"containers":[{"name":"c"}]}}'}, False),
    ("k8s_account_starts_pod_with_node_disk.yml", {"verb": "create", "objectRef.resource": "pods", "user.username": "system:serviceaccount:kube-system:daemon-set-controller", "requestObject": '{"hostPath":{}}'}, False),
    ("k8s_account_asks_for_its_rights.yml", {"objectRef.resource": "selfsubjectrulesreviews", "user.username": "system:serviceaccount:shop:web"}, True), ("k8s_account_asks_for_its_rights.yml", {"objectRef.resource": "selfsubjectrulesreviews", "user.username": "sara@example.com"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_hop_lab():
    pytest.importorskip("pyroute2")
    if not sys.platform.startswith("linux") or os.geteuid(): pytest.skip("needs Linux and root")
    assert [r[1:] for r in load("lab/pod-to-cloud/hop.py").run()] == [("keys", "keys"), ("nothing", "keys"), ("nothing", "keys")]


def test_cluster_lab():
    pytest.importorskip("yaml"); b = os.environ.get("KUBEBUILDER_ASSETS")
    if not b: pytest.skip("set KUBEBUILDER_ASSETS to the folder with kube-apiserver and etcd")
    Y, N = "YES", "no"; assert [r[1:] for r in load("lab/pod-to-cloud/cluster.py").run(b)[1]] == [("yes", Y, Y, Y, Y), ("yes", N, Y, Y, Y), ("yes", Y, N, N, N), ("yes", N, N, N, N), ("yes", N, N, N, N), ("no", N, N, N, N)]
