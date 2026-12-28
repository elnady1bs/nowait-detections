import json, pathlib, shutil
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
calls, inside, lab = load("hunting/who_calls_whom.py"), load("hunting/open_inside.py"), load("lab/trusting-services/run.py")
e = lambda f, t, p, code=200, b=300: {"t": "2026-12-01 10:00:00", "from": f, "to": t, "path": p, "code": code, "bytes": b, "tool": ""}
OLD = [e("shop/shop", "orders", f"/orders/{i}") for i in range(30)] + [e("shop/pictures", "orders", "/public/cat.png")]


def test_new_pair_and_old_neighbours():
    assert calls.look([e("shop/shop", "orders", "/orders/991")], OLD) == {}  # another number is the same address
    r = calls.look([e("shop/pictures", "payment", "/refund")], OLD); assert list(r.values())[0]["sure"]
    r = calls.look([e("shop/pictures", "payment", "/refund", 403)], OLD); assert not list(r.values())[0]["sure"]


def test_forgotten_address_and_dots():
    r = calls.look([e("shop/pictures", "orders", "/old/all", b=90000)], OLD); x = r[("shop/pictures", "orders", "/old/all")]; assert x["sure"] and "300 times more" in " ".join(x["why"])
    for p in ("/show/../old/all", "/show/%2e%2e/old", "/show/%252e%252e%252fold", "/a/..;/b"): assert calls.dots(p), p
    for p in ("/files/report..pdf", "/a/b", "/x?next=../y"): assert not calls.dots(p), p


def test_reads_istio(tmp_path):
    f = tmp_path / "a.jsonl"; f.write_text(json.dumps({"start_time": "2026-12-01T10:00:00.000Z", "downstream_peer_uri_san": "spiffe://cluster.local/ns/shop/sa/pictures", "authority": "orders:8080", "path": "/x", "response_code": 200, "bytes_sent": 5}) + "\nnot json\n")
    assert [(x["from"], x["to"], x["code"]) for x in calls.read(f)] == [("shop/pictures", "orders", 200)]


m = lambda kind, name, ns=None, labels=None, **k: {"kind": kind, "metadata": {"name": name, **({"namespace": ns} if ns else {}), "labels": labels or {}}, **k}
NS = [m("Namespace", n, labels={"stage": s}) for n, s in (("orders", "production"), ("shop", "production"), ("staging", "test"))]
SVC = [m("Service", "orders", "orders", spec={"selector": {"app": "orders"}})]


def test_open_inside():
    r = inside.look(NS + SVC, ["staging"])[0]; assert r["all"] and r["tests"] == ["staging"] and not r["safe"]
    np = m("NetworkPolicy", "x", "orders", spec={"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"stage": "production"}}}]}]})
    r = inside.look(NS + SVC + [np], ["staging"])[0]; assert r["from"] == ["orders", "shop"] and not r["tests"] and not r["safe"]


def test_our_policy_files_do_what_they_say():
    yaml = pytest.importorskip("yaml"); L = lambda f: list(yaml.safe_load_all((ROOT / f).read_text()))
    r = inside.look(NS + SVC + L("policy/only_these_callers.istio.yaml"), ["staging"])[0]; assert r["safe"] and not r["tests"]
    r = inside.look(NS + SVC + L("policy/only_these_callers.istio.yaml")[1:], ["staging"])[0]; assert not r["safe"]  # without STRICT a call without a certificate still comes in
    assert inside.look(NS + SVC + L("policy/test_stays_out.netpol.yaml"), ["staging"])[0]["from"] == ["orders", "shop"]


@pytest.mark.parametrize("name,event,want", [
    ("web_path_walks_up_and_gets_an_answer.yml", {"cs-uri-stem": "/show/../old/all", "sc-status": 200}, True), ("web_path_walks_up_and_gets_an_answer.yml", {"cs-uri-stem": "/show/../old/all", "sc-status": 404}, False), ("web_path_walks_up_and_gets_an_answer.yml", {"cs-uri-stem": "/show/cat.png", "sc-status": 200}, False),
    ("internal_api_asked_with_a_script_tool.yml", {"cs-host": "orders.internal.example.com", "cs-user-agent": "Python-urllib/3.11"}, True), ("internal_api_asked_with_a_script_tool.yml", {"cs-host": "www.example.com", "cs-user-agent": "curl/8.1"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_lab():
    if not lab.tool("initdb") or not shutil.which("openssl"): pytest.skip("needs PostgreSQL and openssl")
    assert [(r["works"], r["outside"], r["inside"], r["shop"], r["database"]) for r in lab.run()] == [(True, 200, 200, 200, 200)] * 2 + [(True, 0, 0, 200, 200), (True, 0, 0, 4, 200), (True, 0, 0, 4, 0)]


def test_sql_lists_accounts(tmp_path):
    if not lab.tool("initdb"): pytest.skip("needs PostgreSQL")
    tmp_path.chmod(0o755); d = pathlib.Path(__import__("tempfile").mkdtemp()); d.chmod(0o755); D = lab.Data(d)
    try: ok, r = D.ask("boss", "boss", (ROOT / "hunting/who_reads_what.sql").read_text()); assert ok and "app|2|2|0|" in r and "pictures_app|1|2|0|" in r and "boss|2|2|2|superuser" in r
    finally: D.stop(); shutil.rmtree(d, ignore_errors=True)
