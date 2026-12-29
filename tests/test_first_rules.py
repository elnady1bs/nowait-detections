import importlib.util, json, re, pathlib, shutil, subprocess, sys
import pytest
ROOT = pathlib.Path(__file__).resolve().parents[1]; FIRST = ROOT / "first-rules"
spec = importlib.util.spec_from_file_location("first_check", FIRST / "check.py"); C = importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
EXAMPLE = FIRST / "root-was-refused"


@pytest.mark.parametrize("d", C.folders(), ids=lambda d: d.name)
def test_every_first_rule(d): assert C.check(d) == []


def test_the_template_says_what_is_missing():
    bad = "\n".join(C.check(FIRST / "_template")); assert "YOUR" in bad and "id has to be a new one" in bad and bad.count("why.md") == 3


NEW = "11111111-2222-4333-8444-555555555555"


@pytest.fixture
def copy(tmp_path):
    """A good folder with an id of its own."""
    def make():
        d = tmp_path / "x"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(EXAMPLE, d)
        t = (d / "rule.yml").read_text(encoding="utf-8"); (d / "rule.yml").write_text(re.sub(r"(?m)^id: .*", f"id: {NEW}", t), encoding="utf-8"); assert C.check(d) == []; return d
    return make


@pytest.fixture
def broken(copy):
    def change(file, old, new):
        d = copy(); t = (d / file).read_text(encoding="utf-8"); assert old in t
        (d / file).write_text(t.replace(old, new), encoding="utf-8"); return "\n".join(C.check(d))
    return change


def test_the_check_sees_mistakes(copy, broken):
    assert "the rule says silence" in broken("rule.yml", "type: Root", "type: root-user") and "cannot be run" in broken("rule.yml", "refused and root", "refused and rooot")
    assert "may be real" in broken("events.jsonl", "203.0.113.9", "8.8.8.8") and "may be real" in broken("why.md", "The owner who", "owner@company.org who")
    assert "made is one of" in broken("events.jsonl", "Synthetic", "Our company") and "no author" in broken("rule.yml", "author: No, Wait.", "author:")
    assert "What gets past it" in broken("why.md", "## What gets past it", "## More") and "YAML" in broken("rule.yml", "title: The", "title: [The")
    d = copy(); (d / "events.jsonl").write_text("nonsense\n"); assert "line 1" in "\n".join(C.check(d))


def test_the_numbers_of_the_article():
    run = lambda *a: subprocess.run([sys.executable, FIRST / "check.py", *a], capture_output=True, text=True, cwd=ROOT)
    r = run("root-was-refused", "catch/002-no-second-lock/events/sign-ins.jsonl"); assert r.returncode == 0 and "4 of 42 events" in r.stdout and r.stdout.count("refused") == 4
    assert run("root-was-refused").stdout == "root-was-refused: ready to send\n" and "No, Wait.: The Root Account" in run("--names").stdout and run("nothing-here").returncode == 2


HEAD = [  # what a beginner writes, and the sentence
    ("level: medium", "level: middle", "level is one of"), ("status: experimental", "status: new", "status is one of"),
    ("date: 2026-12-29", "date: 29.12.2026", "date is written like"), ("date: 2026-12-29", "date: 2026/12/29", "date is written like"), ("date: 2026-12-29", "date: 2026-13-40", "date that does not exist"),
    ("author: No, Wait.", "author: 7", "author has to be text"), ("    - The owner of", "    The owner of", "falsepositives is a list"), ("attack.initial-access", "initial access", "Sigma tool"),
    ("    product: aws\n    service: cloudtrail", "    system: aws", "logsource needs"), ("refused and root", "refused and (root", "rule cannot be run"), ("userIdentity.type: Root", "userIdentity.type|re: '('", "rule cannot be run"), ("        userIdentity.type: Root", "        Root", "rule cannot be run"),
]


@pytest.mark.parametrize("old, new, says", HEAD, ids=lambda x: str(x).strip().replace("\n", " ")[:30])
def test_the_head_of_the_rule(broken, old, new, says): assert says in broken("rule.yml", old, new)


def test_the_copied_id(broken):
    assert "already taken by first-rules/root-was-refused/rule.yml" in broken("rule.yml", NEW, C.rule_of(EXAMPLE)["id"])
    assert "already taken by first-rules/root-was-refused/rule.yml" in broken("rule.yml", NEW, C.rule_of(EXAMPLE)["id"].upper()); assert "already taken by catch/" in broken("rule.yml", NEW, "ed0c5555-4f69-5965-8681-6172ea62a98d")


def test_files_from_other_editors(copy):
    for f in ("rule.yml", "events.jsonl", "why.md"):
        d = copy(); raw = (d / f).read_bytes(); (d / f).write_bytes(b"\xef\xbb\xbf" + raw); assert C.check(d) == [], f
        (d / f).write_bytes(raw.replace(b"\n", b"\r\n")); assert C.check(d) == [], f
        for code in ("utf-16", "latin-1"):
            (d / f).write_bytes((raw.decode("utf-8") + "# \u00e9\n").encode(code)); assert [f"{f} is not saved as UTF-8" in x for x in C.check(d)] == [True], (f, code)
        (d / f).unlink(); assert C.check(d) == [f"{f} is missing"]


def test_step_five_speaks_in_sentences(copy, monkeypatch, capsys):
    d = copy(); monkeypatch.setattr(C, "HERE", d.parent); events = str(ROOT / "catch/002-no-second-lock/events/sign-ins.jsonl"); rule = (d / "rule.yml").read_text(encoding="utf-8")
    def say(file=events): n = C.main(["x", file]); return n, capsys.readouterr().out
    n, out = say(); assert n == 0 and "4 of 42 events" in out
    for new, says in ((rule.replace("refused and root", "refused and rooot"), "cannot be run"), (rule.replace("title: The", "title: [The"), "as YAML"), (rule.split("detection:")[0], "needs a condition"), ("", "empty")):
        (d / "rule.yml").write_text(new, encoding="utf-8"); n, out = say(); assert n == 1 and says in out and "Traceback" not in out
        assert C.main(["--names"]) == 0; capsys.readouterr()
    (d / "rule.yml").write_bytes(b"\xff\xfe"); n, out = say(); assert n == 1 and "UTF-8" in out
    (d / "rule.yml").unlink(); n, out = say(); assert n == 1 and "rule.yml is missing" in out
    (d / "rule.yml").write_text(rule, encoding="utf-8"); (d / "e.jsonl").write_bytes(b"\xe9\n"); n, out = say(str(d / "e.jsonl")); assert n == 2 and "UTF-8" in out
    (d / "e.jsonl").write_text("[]\n"); n, out = say(str(d / "e.jsonl")); assert n == 2 and "No events" in out
    assert say("nothing.jsonl")[0] == 2


def test_a_missing_package_is_a_sentence():
    r = subprocess.run([sys.executable, "-c", f"import sys, runpy; sys.modules['sigma.collection'] = None; sys.argv = ['check.py', 'root-was-refused']; runpy.run_path({str(FIRST / 'check.py')!r}, run_name='__main__')"], capture_output=True, text=True)
    assert r.returncode == 1 and "pip install pyyaml pysigma" in r.stderr and "Traceback" not in r.stderr
