"""The script for a real SIEM, tried against two small servers that play Elasticsearch and Splunk. This tests the script. It says nothing about the queries: for that you need the real one."""
import http.server, json, pathlib, re, subprocess, sys, threading, urllib.parse
import pytest, yaml
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "catch"))
import reader, siem_run
RULES = {d.name[:3]: yaml.safe_load((d / "rule.yml").read_text()) for d, _ in siem_run.packs()}


@pytest.fixture
def fake():
    D = {}; BAD = {"on": ""}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, x): b = json.dumps(x).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def body(self): return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        def hits(self, where): return [i for i, e in D[where].items() if reader.fires(RULES[where.split("-")[1]], e)][1 if BAD["on"] == where else 0:]
        def do_GET(self): self.send(200, {"version": {"number": "0.0-fake"}, "entry": [{"content": {"version": "0.0-fake"}}]})
        def do_PUT(self): self.body(); D[self.path[1:]] = {}; self.send(200, {})
        def do_DELETE(self): D.pop(self.path[1:], 0); self.send(200, {})
        def do_POST(self):
            t, u = self.body(), urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query))
            if u.path.endswith("/_bulk"):
                L = t.splitlines(); D[u.path.split("/")[1]] = {json.loads(a)["index"]["_id"]: json.loads(b) for a, b in zip(L[::2], L[1::2])}; return self.send(200, {"items": [{"index": {"_id": json.loads(a)["index"]["_id"], "status": 201}} for a in L[::2]]})
            if u.path.endswith("/_search"): return self.send(200, {"hits": {"hits": [{"_id": i} for i in self.hits(u.path.split("/")[1])]}})
            if u.path == "/_query": return self.send(400, {"error": {"type": "parsing_exception", "reason": "line 1"} if "042" in BAD["on"] and "retries" in t else {"type": "verification_exception", "reason": "Unknown index [logs-*]"}})
            if u.path.endswith("/simple"): e = json.loads(t); D.setdefault(q["source"], {})[e.pop("catch_id")] = e; return self.send(200, {})
            f = dict(urllib.parse.parse_qsl(t))
            if u.path.endswith("/jobs"): w = re.search(r'source="([^"]+)"', f["search"])[1]; return self.send(200, {"results": [{"catch_id": i} for i in (D[w] if " (*)\n| table" in f["search"] else self.hits(w))]})
            self.send(200, {})
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); yield f"http://127.0.0.1:{s.server_port}", BAD; s.shutdown()


@pytest.mark.parametrize("name", ["elastic", "splunk"])
def test_the_script_loads_asks_and_compares(name, fake):
    url, bad = fake; make = {"elastic": siem_run.Elastic, "splunk": siem_run.Splunk}[name]; r = siem_run.run(name, make(siem_run.Web(url)))
    assert len(r) == len(RULES) and {x["is"] for x in r.values()} <= {"same", "accepted", "not available"} and sum(x["is"] == "same" for x in r.values()) >= 20
    assert r["036"]["files"]["access.jsonl"]["rule"] == r["036"]["files"]["access.jsonl"]["query"] > 0
    bad["on"] = "catch-036-access"; assert siem_run.run(name, make(siem_run.Web(url)))["036"]["is"] == "different"


def test_a_query_that_the_siem_refuses_is_wrong(fake):
    url, bad = fake; bad["on"] = "042"; assert siem_run.run("elastic", siem_run.Elastic(siem_run.Web(url)))["042"]["is"] == "wrong"


@pytest.mark.parametrize("code,kind,reason,want", [(200, "", "", "accepted"), (400, "verification_exception", "Unknown index [logs-x-*]", "accepted"), (400, "verification_exception", "Found 2 problems\nline 1:9: Unknown column [a]\nline 2:3: Unknown column [b], did you mean [c]?", "accepted"),
    (400, "verification_exception", "Found 2 problems\nline 1:9: Unknown column [a]\nline 2:3: first argument of [SUM(b)] must be [numeric], found value [b] type [keyword]", "wrong"), (400, "verification_exception", "Found 1 problem\nline 1:9: Unknown function [COUNTX]", "wrong"), (400, "parsing_exception", "line 1:1: mismatched input", "wrong"), (500, "", "", "wrong")])
def test_only_a_missing_index_or_field_is_accepted(code, kind, reason, want):
    web = lambda *a: (code, json.dumps({"error": {"type": kind, "reason": reason}})); assert siem_run.Elastic(web).check("FROM x")[0] == want


def test_it_talks_only_to_this_computer_and_accepts_no_licence():
    with pytest.raises(SystemExit): siem_run.Web("https://siem.example.com:9200")
    r = subprocess.run([sys.executable, str(ROOT / "catch/siem_run.py"), "splunk"], capture_output=True, text=True); assert r.returncode == 2 and "does not accept it for you" in r.stdout


def test_a_result_file_knows_every_pack():
    f = ROOT / "catch/siem-results.json"
    if f.exists():
        for name, x in json.loads(f.read_text()).items(): assert set(x["packs"]) == set(RULES) and x["siem"] and x["day"] and "fake" not in x["siem"], name
