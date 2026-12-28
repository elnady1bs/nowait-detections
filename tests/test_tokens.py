import datetime, json, os, pathlib, shutil
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
story, old, lab = load("hunting/token_story.py"), load("hunting/old_tokens.py"), load("lab/token-without-address/run.py")
LOG = list(story.read(ROOT / "tests/samples/k8s_tokens_audit.jsonl"))  # cut from the log of our lab, a real API server


def test_three_kinds_of_tokens():
    r = story.look(LOG); assert len(r) == 3 and not any(t["sure"] for t in r)
    kinds = {t["kind"]: " ".join(t["why"]) for t in r}
    assert "until the secret is deleted" in kinds["an old secret, never ends"] and "deleting a pod does not end it" in kinds["ordered by hand, tied to no pod"] and "pod web-1" in kinds


def test_a_token_from_outside():
    r = story.look(LOG, ["127.0.0.0/8"]); assert not any(t["sure"] for t in r)
    r = story.look(LOG, ["10.0.0.0/8"]); assert all(t["sure"] and "it came from outside: 127.0.0.1" in t["why"] for t in r)


def test_one_pod_two_addresses():
    e = next(e for e in LOG if (e["user"].get("extra") or {}).get("authentication.kubernetes.io/pod-name")); f = {**e, "sourceIPs": ["203.0.113.9"]}
    t = next(t for t in story.look([e, f, f]) if t["pod"]); assert t["sure"] and "2 addresses" in " ".join(t["why"])
    assert not story.look([e, e])[0]["why"]  # a pod that does its work


def test_node_orders_are_quiet():
    o = next(e for e in LOG if (e.get("objectRef") or {}).get("subresource") == "token"); n = {**o, "user": {"username": "system:node:n1"}}; num = o["annotations"]["authentication.kubernetes.io/issued-credential-id"]
    use = next(e for e in LOG if num in str((e["user"].get("extra") or {}))); assert "not by a node" in " ".join(story.look([o, use])[0]["why"]); assert not story.look([n, use])[0]["why"]


OLD = """shop    web-old     web      2024-01-10T00:00:00Z   2026-12-27   <none>
tools   ci-token    ci       2023-05-01T00:00:00Z   <none>       <none>
tools   dash        dash     2022-05-01T00:00:00Z   2024-01-01   2025-06-01
"""


def test_old_tokens():
    day = datetime.date(2026, 12, 28); r = old.look(old.read(OLD), day); assert [x["name"] for x in r] == ["ci-token", "web-old", "dash"] and r[1]["quiet"] == 1 and r[1]["age"] == 1083
    r = old.look(old.read(OLD), day, ["shop/web"]); assert r[0]["name"] == "web-old" and r[0]["admin"]
    assert old.read("") == []


order = {"verb": "create", "objectRef.resource": "serviceaccounts", "objectRef.subresource": "token", "responseStatus.code": 201}


@pytest.mark.parametrize("name,event,want", [
    ("k8s_token_ordered_by_somebody.yml", {**order, "user.username": "dev@example.com"}, True), ("k8s_token_ordered_by_somebody.yml", {**order, "user.username": "system:node:n1"}, False), ("k8s_token_ordered_by_somebody.yml", {**order, "user.username": "dev@example.com", "responseStatus.code": 403}, False),
    ("k8s_token_ordered_by_somebody.yml", {**order, "user.username": "system:serviceaccount:kube-system:x"}, False), ("k8s_token_ordered_by_somebody.yml", {**order, "user.username": "system:serviceaccount:external-secrets:external-secrets"}, True),
    ("k8s_token_without_an_end_is_used.yml", {"annotations.authentication.k8s.io/legacy-token": "system:serviceaccount:shop:web"}, True), ("k8s_token_without_an_end_is_used.yml", {"user.username": "system:serviceaccount:shop:web"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_lab():
    b = os.environ.get("K8S_BIN")
    if not b or not shutil.which("openssl"): pytest.skip("needs K8S_BIN, a folder with kube-apiserver and etcd")
    r = lab.run(b); Y, N = True, False; year = 365 * 86400
    assert [x[1] // 86400 if x[1] and x[1] > 7200 else x[1] for x in r["rows"]] == [365, 600, 1, None] and r["strict"] < 3700 < year
    assert [x[2] for x in r["rows"]] == [[Y, Y, N, Y, N], [N, N, Y, Y, Y], [Y, Y, N, Y, N], [Y, Y, N, Y, N]]
    assert [x[0] for _, x in r["after"]] == [N, N, Y, Y] and [x[0] for _, x in r["secret"]] == [N, N, Y, N] and [x[0] for _, x in r["account"]] == [N] * 4 and all(x[3] for _, x in r["account"])
    assert r["label"] == [N, Y] and [v for _, v in r["policy"]] == [Y, N, N, Y, N]
