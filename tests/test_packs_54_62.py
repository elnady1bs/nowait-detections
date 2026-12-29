import datetime, json, os, pathlib, shutil
import pytest
from test_session import load
R = pathlib.Path(__file__).resolve().parents[1]
rows = lambda p: [json.loads(l) for l in (R / p).read_text().splitlines()]


def test_54_operator_rights():
    m = load("hunting/operator_rights.py"); sa = [{"kind": "ServiceAccount", "name": "op", "namespace": "x"}]
    role = lambda n, r: {"kind": "ClusterRole", "metadata": {"name": n}, "rules": r}; bind = lambda n: {"kind": "ClusterRoleBinding", "metadata": {"name": n}, "roleRef": {"name": n}, "subjects": sa}
    f = m.scan({"items": [role("a", [{"resources": ["secrets", "pods/exec"], "verbs": ["*"]}]), bind("a")]}, [{"user": {"username": "system:serviceaccount:x:op"}, "objectRef": {"namespace": "shop"}}])
    assert f == [{"who": "x/op", "role": "a", "can": ["reads every secret", "runs commands in every pod"], "used_in": ["shop"]}]
    assert m.scan([role("b", [{"resources": ["configmaps"], "verbs": ["get"]}, {"resources": ["secrets"], "resourceNames": ["one"], "verbs": ["get"]}]), bind("b")]) == []
    assert m.scan([role("c", [{"resources": ["*"], "verbs": ["*"]}])]) == []  # a role that nobody has is not a finding


def test_55_plain_calls():
    m = load("hunting/mesh_plain_calls.py"); pa = lambda ns, mode, **k: {"metadata": {"name": "p", "namespace": ns}, "spec": {"mtls": {"mode": mode}, **k}}
    assert "not strict" in m.policies({"items": []})[0]
    assert m.policies({"items": [pa("istio-system", "STRICT")]}) == []
    assert m.policies({"items": [pa("istio-system", "STRICT"), pa("shop", "PERMISSIVE")]}) == ["shop/p: the namespace accepts plain calls (PERMISSIVE)"]
    assert "port 8080" in m.policies({"items": [pa("istio-system", "STRICT"), pa("shop", "STRICT", selector={"a": 1}, portLevelMtls={"8080": {"mode": "DISABLE"}})]})[0]
    q = lambda p, n: {"metric": {"source_workload": "old", "destination_service_name": "pay", "destination_service_namespace": "shop", "connection_security_policy": p}, "value": [0, n]}
    assert m.plain({"data": {"result": [q("mutual_tls", "9"), q("none", "3"), q("none", "0")]}}) == ["old -> shop/pay: 3 plain calls"]


def test_55_two_doors():
    pytest.importorskip("cryptography"); r = load("lab/mesh-both-doors/run.py").run()
    assert r["accepts both"]["stranger"] == "200, caller=nobody" and r["accepts both, with a list of callers"]["stranger"] == "403, caller=nobody"
    assert r["asks for a certificate"]["stranger"] == "refused" and all(x["shop"] == "200, caller=shop" and not x["token_on_wire_shop"] and x["token_on_wire_plain"] for x in r.values())


@pytest.mark.skipif(not os.path.isdir("/proc/1") or not shutil.which("git"), reason="needs Linux and git")
def test_56_runner():
    m = load("lab/runner-yesterday/run.py"); got = [m.run(**k) for _, k in m.SETS]
    assert got[0][0] == ["false deploy", "hook", "still running"] == got[1][0] and got[2][0] == ["still running"] and got[3][0] == []
    assert len(got[0][1]) == 3 and all("(" in x for x in got[0][1])


def test_56_leftovers(tmp_path):
    m = load("hunting/runner_leftovers.py"); (tmp_path / "a").write_text("1"); a = m.picture(tmp_path); assert m.compare(a, a) == []
    (tmp_path / "a").write_text("2"); (tmp_path / ".npmrc").write_text("x"); assert m.compare(a, m.picture(tmp_path)) == ["new: .npmrc (a package tool reads it)", "changed: a"]


def test_57_answers():
    m = load("hunting/answers_with_markup.py")
    assert m.look("**fine** <b>bold</b> one = two") == [] and m.look("Write `<script>` like this:\n```\n<img onerror=x>\n```") == []
    assert m.look('<img src="x" onerror="y">') == ["an event that runs code"] and m.look("[a](javascript:x)") == ["a link that runs code"]
    assert m.look("![a](https://cdn.shop.example/a.png)", ["shop.example"]) == [] and m.look("![a](https://notshop.example/a.png?d=1)", ["shop.example"]) == ["a picture from notshop.example, with data in its address"]


def test_58_agents():
    m = load("lab/agent-messages/run.py"); r = m.run(); per = [[r[s, c] == "PAID" for c, _ in m.CASES] for s, _ in m.SETS]
    assert per == [[True] * 5, [True, False, True, True, True], [True, False, False, True, True], [True, False, False, False, True], [True, False, False, False, False]]
    c = load("hunting/agent_mail_check.py"); rules = {"may": {"finance": {"pay": ["planner"]}}, "needs_person": ["pay"]}; ok = {"id": "1", "from": "planner", "to": "finance", "task": "pay", "signed_by": "planner", "approved_by": "mona"}
    assert c.check([ok], rules) == [] and "second time" in c.check([ok, ok], rules)[0][1][0]
    assert len(c.check([{**ok, "id": "2", "signed_by": "research", "approved_by": None}], rules)[0][1]) == 3 and "no rule" in c.check([{**ok, "task": "delete"}], rules)[0][1][0]


def test_59_links(tmp_path):
    m = load("hunting/storage_links.py"); day = datetime.date(2026, 12, 29); f = tmp_path / "wiki.md"; base = "https://lab.blob.core.windows.net/offers/a.csv?sv=2024-11-04&sr=b&sp=r&spr=https&"
    f.write_text(f"{base}se=2027-01-01T00:00:00Z&skoid=x&sig=SECRET1\n{base.replace('sp=r', 'sp=rw')}se=2036-01-01&amp;sig=SECRET2\n{base}se=2020-01-01&sig=SECRET3\nhttps://example.com/?q=1\n"); r = m.search([str(tmp_path)], day)
    assert [len(x[3]) for x in r] == [0, 3, 0] and "ended on" in r[2][2] and "SECRET" not in str(r)


def test_60_fields():
    m = load("lab/hidden-field/run.py"); r = m.run(); saved = [[r[n, w][1] for w, _, _ in m.TRIES] for n, _ in m.WAYS]
    assert saved == [[True] * 4, [True, False, True, True], [True, False, False, False], [True, False, False, False]] and r["A list, and an error for the rest", "role: admin"][0] == 400
    h = load("hunting/fields_nobody_asked_for.py"); q = lambda f, s=200, p="/users/42": {"user": "u", "method": "PATCH", "path": p, "status": s, "fields": f}; ok = {"PATCH /users/{id}": ["name"]}
    assert h.look([q(["name"])], ok) == [] and "gives power" in h.look([q(["name", "role"])], ok)[0] and "refused with 400" in h.look([q(["role"], 400)], ok)[0] and h.look([q(["a"], p="/x/1"), q(["a"], p="/x/2")], ok) == ["PATCH /x/{id}: we have no list for this route"]


def test_61_tickets():
    m = load("lab/old-ticket/run.py"); r, fresh = m.model(); assert [(a, b) for _, a, b in r] == [(True, True), (True, True), (False, False)] and fresh
    h = load("hunting/ticket_name_and_sid.py"); e = rows("lab/old-ticket/recorded-golden-ticket.jsonl")
    assert len(h.look(e, known={"administrator"})) == 2 and h.look([x for x in e if "fakeuser" not in str(x)], known={"administrator"}) == []
    assert h.look([{"EventID": 4624, "TargetUserName": "mona", "TargetUserSid": "S-1-5-21-1-2-3-500"}], {"S-1-5-21-1-2-3-500": "Administrator"}) and not h.look([{"EventID": 4624, "TargetUserName": "mona", "TargetUserSid": "S-1-5-21-1-2-3-9"}])
    assert h.age({"PasswordLastSet": "/Date(1577836800000)/"}, datetime.date(2020, 1, 11)) == (datetime.date(2020, 1, 1), 10)


def test_62_trail():
    m = load("hunting/quiet_trail.py"); e = rows("lab/quiet-trail/recorded-events.jsonl"); hit = [x["eventName"] for x in e if m.quieter(x)]
    assert len(e) == 15 and hit.count("DeleteTrail") == 3 and hit.count("StopLogging") == 1 and hit.count("PutBucketLifecycle") == 5 and len(hit) == 9
    assert m.quieter({"eventName": "PutEventSelectors", "requestParameters": {"trailName": "t", "eventSelectors": [{"includeManagementEvents": False}]}}) and not m.quieter({"eventName": "PutBucketLifecycle", "requestParameters": {"bucketName": "x", "expirationDays": 400}})
    t = lambda h: {"awsRegion": "r", "eventTime": f"2026-01-01T{h:02}:00:00Z"}; assert m.silence([t(1), t(2), t(12)], 6) == ["r: no event for 10 hours, from 2026-01-01 02:00 UTC"] and not m.silence([t(1), t(2)], 6)
