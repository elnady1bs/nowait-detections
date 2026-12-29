import hashlib, json, pathlib, subprocess, sys
import pytest, yaml
ROOT = pathlib.Path(__file__).resolve().parents[1]; CATCH = ROOT / "catch"; sys.path.insert(0, str(CATCH))
import reader
PACKS = sorted(CATCH.glob("0*")); FILES = ["README.md", "hunt.md", "rule.yml", "triage.md", "source.md", "test.md", "noise.md", "beat-this-rule.md", "card.md", "pack.json", "siem/splunk.txt", "siem/elastic.txt", "siem/sentinel.txt"]
ev = lambda d, f: [json.loads(l) for l in (d / "events" / f).read_text().splitlines()]
rule = lambda d, f="rule.yml": yaml.safe_load((d / f).read_text())
hits = lambda d, f, r="rule.yml": {e["id"] for e in ev(d, f) if reader.fires(rule(d, r), e["event"])}
P = {d.name[:3]: d for d in PACKS}


@pytest.mark.parametrize("d", PACKS, ids=lambda d: d.name)
def test_every_pack_is_complete(d):
    assert [f for f in FILES if not (d / f).exists()] == []
    p = json.loads((d / "pack.json").read_text()); assert len(p["triage"]) == 5 and p["review"] > "2026-12-29"
    for f in p["evidence"]["files"]: assert hashlib.sha256((d / "events" / f["name"]).read_bytes()).hexdigest() == f["sha256"], f["name"]
    assert len({rule(d, r[1])["id"] for r in p["rules"]}) == len(p["rules"])
    for x in p["evades"]:  # what we say gets past the rule really gets past it
        if x.get("seen"): same = [e for e in ev(d, x["seen"]) if e["what"] == x["ids"]]; assert same and not any(reader.fires(rule(d), e["event"]) for e in same), x["what"]


def test_case_1():
    d = P["001"]; assert [len(hits(d, "cloudtrail.jsonl", r)) for r in ("history/v1.yml", "history/v2.yml", "rule.yml")] == [54, 33, 44]
    kinds = {e["what"] for e in ev(d, "cloudtrail.jsonl") if e["id"] in hits(d, "cloudtrail.jsonl")}
    assert kinds == {"a key for somebody else, from a user", "a key for somebody else, from an admin role"}


def test_case_22():
    d = P["022"]; quiet = {"web", "closed-door", "ordinary-in-tools"}; everything = {e["id"] for e in ev(d, "request-label.jsonl")}
    assert hits(d, "request-label.jsonl", "history/v1.yml") == {"privileged"} and len(hits(d, "request-label.jsonl", "history/v2.yml")) == 4
    assert hits(d, "request-label.jsonl") == hits(d, "metadata-label.jsonl") == everything - quiet
    assert not hits(d, "metadata-label.jsonl", "history/v2.yml") and not hits(d, "request-no-label.jsonl")


def test_case_93():
    d = P["093"]; r = ("history/v1.yml", "history/v2.yml", "history/v3.yml", "rule.yml")
    assert [len(hits(d, "thirty-spellings.jsonl", x)) for x in r] == [1, 12, 30, 30] and [len(hits(d, "first-recording.jsonl", x)) for x in r] == [0, 1, 1, 1]
    assert hits(d, "own-spellings.jsonl") == {e["id"] for e in ev(d, "own-spellings.jsonl") if e["ran"]} and "--enc" not in hits(d, "own-spellings.jsonl", "history/v3.yml")
    assert "-EA" not in hits(d, "thirty-spellings.jsonl")


def test_the_reader_is_never_silent_about_what_it_does_not_know():
    r = lambda det: {"detection": det}
    assert reader.fires(r({"a": {"x.y": [1, 2]}, "condition": "a"}), {"x": {"y": 2}}) and not reader.fires(r({"a": {"x": True}, "condition": "a"}), {"x": 1})
    assert reader.fires(r({"a": {"x": None}, "b": {"y": "Q"}, "condition": "a and (b or not b)"}), {"y": "q"})
    assert reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "1 of a*"}), {"x": 2}) and not reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "all of a*"}), {"x": 2})
    for bad in ({"a": {"x|base64": 1}, "condition": "a"}, {"a": {"x": 1}, "condition": "b"}, {"a": {"x": 1}, "condition": "a a"}):
        with pytest.raises(ValueError): reader.fires(r(bad), {"x": 1})


def test_the_command_line(tmp_path):
    run = lambda *a: subprocess.run([sys.executable, str(CATCH / "catch.py"), *a], capture_output=True, text=True)
    assert run().returncode == 0 and "Thirty Spellings" in run().stdout
    f = tmp_path / "x.jsonl"; f.write_text(json.dumps({"Records": [ev(P["001"], "cloudtrail.jsonl")[-10]["event"]]}) + "\nnot json\n")
    r = run("1", str(f)); assert r.returncode == 1 and "1 of 1" in r.stdout and "skipped" in r.stderr
    f.write_text("nothing\n"); assert run("1", str(f)).returncode == 2 and run("7", str(f)).returncode == 2


def test_the_two_pages_know_every_pack():
    m, h = (CATCH / "for-your-manager.md").read_text(), (CATCH / "start-here.md").read_text()
    for d in PACKS: assert f"]({d.name})" in m and f"case {int(d.name[:3])}" in h, d.name
