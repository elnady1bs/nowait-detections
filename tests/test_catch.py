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


KINDS = {  # what each version says about each kind of event. 1: it speaks
    "002": {"a role came in, MFA was somewhere else": "100", "a user came in without MFA": "111", "root came in without MFA": "101", "refused, without MFA": "100", "refused, with MFA": "000"},
    "003": {"the trail was stopped": "111", "the trail was deleted": "011", "the log bucket deletes after one day": "001", "the log bucket was deleted": "001", "the trail records more than before": "000", "normal work on a trail": "000", "the trail leaves out events": "001", "the trail records one region less than before": "001"},
    "004": {"somebody else signed in": "000", "root signed in": "011", "root was refused": "011", "root opened a page": "001", "root changed an MFA device": "001", "AWS worked in the name of root": "000", "AWS wrote a service event": "000"},
    "005": {"a version with every right, not switched on yet": "011", "an old version was switched on": "001", "refused: this version does not exist": "000", "every right, switched on at once": "111", "every right, inside a list": "001", "every right, with a space": "001", "every right on IAM only": "000", "everything except one thing": "000", "a policy that forbids everything": "000", "a small policy": "000"},
    "006": {"shared with everybody": "111", "shared with a stranger": "011", "shared with its own account": "010", "refused: no such account": "010", "the share was taken away": "000", "nothing was added": "000", "a snapshot was made": "000", "the whole image is shared": "000"},
    "007": {"open to everybody, every port": "011", "SSH from one address": "000", "open to everybody, with IPv6 only": "001", "open to everybody, SSH only": "111", "the web port of a website": "010", "the internet in two halves": "000", "an old rule was changed": "000"},
    "009": {"a scanner, and many doors were closed": "111", "a scanner, and most doors were open": "101", "a scanner that just started": "001", "one service, asked in every region": "100", "work with encryption keys": "000", "one question, many times": "000", "one call of a scanner": "000"},
    "010": {"a new secret": "011", "a new trust for another platform": "001", "a second secret, next to the first": "001", "a new name": "000", "an echo of the same change": "000"},
    "011": {"he said no, and then yes": "011", "he said no every time": "010", "one push, one yes": "000", "one answer in the storm": "000", "Entra: he said no": "000"},
    "017": {"the code was changed by hand": "011", "another role changed the code": "011", "the pipeline changed the code": "010", "a layer was added, and the code stayed": "000", "refused": "010"},
    "008": {"our server, through our own exit": "100", "our server, inside our network": "000", "AWS worked for our server": "100", "the role of the server, from a home": "111", "the role of the server, from a home, and refused": "111", "the role of the server, from a rented server in the same cloud": "101", "the thief stays on our server": "100", "a person with her own role, from home": "000"},
    "012": {"one sign-in event of the session": "000", "the same laptop, on another network": "100", "a thief with a copy of the same system and browser": "110", "one session, two networks, two programs": "111", "the phone answered a push": "100", "one session, two networks, two systems": "101"},
    "013": {"the agent looks at its own computer": "100", "the patch pipeline sent a command": "000", "the cloud event of the person": "000", "the cloud event of his own document": "000", "the role of the pipeline sent another command": "000", "the cloud event that no server ran": "000", "the pipeline looks for updates": "000", "the command of the person": "000", "the document of his own": "000", "a command without a cloud event": "000", "the pipeline role, another command": "000", "the patch pipeline": "010", "a person sent a shell command": "011", "a person used a document of his own": "001", "the role of the pipeline, in other hands": "010", "sent, and no server ran it": "010", "it ran, and our log does not know who sent it": "001"},
    "014": {"files are deleted after one day": "011", "files are deleted after two days": "001", "a normal day": "000", "the bucket is almost empty": "001", "the monthly clean-up": "000", "files are deleted after seven days": "001", "old versions are deleted after one day": "001", "two rules, and the second one deletes": "011", "a folder for temporary files": "010", "logs are deleted after a year": "000", "files move to cheap storage": "000", "a rule that is switched off": "010", "refused": "010"},
    "015": {"home, then the company VPN": "110", "a real flight": "100", "the same laptop, and a map that is wrong": "110", "the private phone, on a network of another country": "111", "two countries, and a computer that we do not know": "111", "the thief rents a server in the same town": "000", "one sign-in event": "000", "two addresses, one town": "000", "the same person, twelve days later": "000", "two towns in 33 seconds": "011"},
    "016": {"the backup reads every new file": "100", "a normal day of a colleague": "000", "a normal day of the shop": "000", "the big report of a colleague": "010", "the thief behind the shop": "001", "the thief, after his files became normal": "000", "a hundred files in one second, by a new name": "000"},
    "018": {"first question": "000", "a list": "000", "a file is read": "000", "a file is removed": "000", "the bucket is removed": "100", "from the first question to the empty bucket": "001", "the same, without the first question": "001", "our job that moves files": "000", "he only copies, and leaves everything": "000", "one file was read": "000", "many lists, and nothing was read": "000", "something was removed, and nothing was read": "000", "a key copied a hundred files, an exfiltration test": "010", "a key asked who it is": "000"},
    "019": {"the role was used": "000", "the trust of the directory was changed": "100", "the trust of an older directory was changed": "100", "the directory gave another app": "000", "the directory gave a role of AWS": "000", "the directory team gives roles as its work": "010", "she got a role and works with it": "010", "he gives the role to a second name": "010", "the second name changes the trust": "000", "one person, all three steps": "011", "another app, no cloud role": "000", "the trust was changed by another door": "000"},
    "020": {"one of the 400 copies": "000", "one of the 60 removals": "000", "a key will be deleted in seven days": "100", "everybody may open files with this key": "000", "everybody may lock with this key": "000", "refused: the key was switched off": "000", "one file was copied with a key": "000", "locked on the same place, with a key of a stranger": "011", "locked under a new name, and the old files removed": "001", "locked with a key that AWS never had": "001", "our move to a company key": "010", "a partner gets three files with his key": "000", "locked with a new key of our own account": "000"},
    "021": {"a shell in the shop, the old way": "111", "a shell in the shop, the new way": "011", "one pod opened a shell in another pod": "011", "attached to the running program": "001", "a second container was put into the pod": "001", "refused: this account may only read": "010", "refused, and kubectl tried the older way": "110", "the test pipeline checks its database": "010", "somebody read the output of a pod": "000"}}


@pytest.mark.parametrize("n", KINDS)
def test_cases_of_release_33_and_34(n):
    d = P[n]; r = [rule(d, x[1]) for x in json.loads((d / "pack.json").read_text())["rules"]]; seen = {}
    for f in sorted((d / "events").iterdir()):
        for e in ev(d, f.name): seen.setdefault(e["what"], set()).add("".join(str(int(reader.fires(x, e["event"]))) for x in r))
    assert seen == {k: {v} for k, v in KINDS[n].items()}


def test_windows_count_from_the_first_event():
    import windows
    e = lambda t, n, k="A": {"eventTime": f"2026-12-29T09:{t}Z", "eventName": n, "eventSource": "s", "awsRegion": "r", "userIdentity": {"accessKeyId": k}}
    rows = [(w, r["calls"], r["different_calls"]) for w, _, r in windows.calls([e("08:00", "x"), e("00:00", "x"), e("05:00", "y"), e("10:00", "z"), e("01:00", "x", "B")])]
    assert rows == [("A", 3, 2), ("A", 1, 1), ("B", 1, 1)]
    p = lambda s, ok, f="OKTA_VERIFY_PUSH": {"published": f"2026-12-29T09:00:{s:02d}Z", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "a"}, "outcome": {"result": "SUCCESS" if ok else "FAILURE"}, "debugContext": {"debugData": {"factor": f}}}
    storm = [p(i, False) for i in range(5)]; last = lambda x: next(windows.pushes(storm + [x]))[2]
    assert last(p(9, True))["push_approved_after_last_failure"] == 1 and last(p(9, True, "PASSWORD_AS_FACTOR"))["push_approved_after_last_failure"] == 0


def test_the_rows_say_what_the_events_say():
    """The rows in the packs of release 34 are made again from the raw events, where the raw events are in the pack."""
    import windows
    raw = lambda n, *f: [e["event"] for x in f for e in ev(P[n], x)]; same = lambda n, f, rows: [{k: v for k, v in e["event"].items() if k in rows[0]} for e in ev(P[n], f)] == rows
    assert same("013", "runs.jsonl", [r for _, _, r in windows.runs(raw("013", "cloud.jsonl", "host.jsonl"))])
    assert same("019", "people.jsonl", [r for _, _, r in windows.people(raw("019", "directory.jsonl", "aws.jsonl"))])
    r = next(windows.chain(raw("018", "chain.jsonl")))[2]; assert ev(P["018"], "own.jsonl")[0]["event"].items() >= r.items() and r["steps"] == 4
    s, _, r = next(windows.sessions(raw("012", "m365.jsonl"))); assert (r["addresses"], r["systems"], r["browsers"], r["events"]) == (2, 2, 1, 4)
    assert next(windows.locks(raw("020", "own.jsonl")))[2]["key_of_another_account"] == 1


def test_the_slow_download_is_the_same_each_time(tmp_path):
    import importlib.util
    s = importlib.util.spec_from_file_location("make16", P["016"] / "make.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    old = (P["016"] / "events/made.jsonl").read_bytes(); m.HERE = tmp_path; m.main(); assert (tmp_path / "events/made.jsonl").read_bytes() == old


def test_travel_and_the_thief_who_becomes_normal():
    import windows
    e = lambda t, a, lat, lon: {"time": t, "resultType": "0", "callerIpAddress": a, "properties": {"userPrincipalName": "m", "location": {"city": "x", "countryOrRegion": "y", "geoCoordinates": {"latitude": lat, "longitude": lon}}, "deviceDetail": {"operatingSystem": "Windows10"}}}
    r = next(windows.travel([e("2026-12-29T09:00:00Z", "a", 0, 0), e("2026-12-29T10:00:00Z", "b", 0, 90)], ("b",)))[2]
    assert r["km"] == 10008 and r["km_per_hour"] == 10008 and r["through_known_exit"] and not r["same_known_device"]
    late = [x["event"] for x in ev(P["016"], "made.jsonl") if x["what"].endswith("became normal")]; assert len(late) == 5 and all(x["usual_new_files"] > 200 for x in late)


def test_the_reader_is_never_silent_about_what_it_does_not_know():
    r = lambda det: {"detection": det}
    assert reader.fires(r({"a": {"x.y": [1, 2]}, "condition": "a"}), {"x": {"y": 2}}) and not reader.fires(r({"a": {"x": True}, "condition": "a"}), {"x": 1})
    assert reader.fires(r({"a": {"x": None}, "b": {"y": "Q"}, "condition": "a and (b or not b)"}), {"y": "q"})
    assert reader.fires(r({"a": {"x|gte": 5}, "condition": "a"}), {"x": 5}) and not reader.fires(r({"a": {"x|gte": 5}, "condition": "a"}), {"x": "9"})
    assert reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "1 of a*"}), {"x": 2}) and not reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "all of a*"}), {"x": 2})
    for bad in ({"a": {"x|base64": 1}, "condition": "a"}, {"a": {"x": 1}, "condition": "b"}, {"a": {"x": 1}, "condition": "a a"}):
        with pytest.raises(ValueError): reader.fires(r(bad), {"x": 1})


def test_the_command_line(tmp_path):
    run = lambda *a: subprocess.run([sys.executable, str(CATCH / "catch.py"), *a], capture_output=True, text=True)
    assert run().returncode == 0 and "Thirty Spellings" in run().stdout
    f = tmp_path / "x.jsonl"; f.write_text(json.dumps({"Records": [ev(P["001"], "cloudtrail.jsonl")[-10]["event"]]}) + "\nnot json\n")
    r = run("1", str(f)); assert r.returncode == 1 and "1 of 1" in r.stdout and "skipped" in r.stderr
    f.write_text("nothing\n"); assert run("1", str(f)).returncode == 2 and run("999", str(f)).returncode == 2


def test_the_two_pages_know_every_pack():
    m, h = (CATCH / "for-your-manager.md").read_text(), (CATCH / "start-here.md").read_text()
    for d in PACKS: assert f"]({d.name})" in m and f"case {int(d.name[:3])}" in h, d.name


def test_sentinel_reads_both_numbers_of_a_bucket_rule():
    """A rule with 365 days for files and 1 day for old versions must not hide behind the first number."""
    text = (CATCH / "014-rule-that-deleted" / "siem" / "sentinel.txt").read_text()
    assert "coalesce(toint" not in text
    assert "Days <= 7 or OldDays <= 7" in text
