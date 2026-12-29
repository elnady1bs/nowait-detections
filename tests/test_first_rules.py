import importlib.util, json, pathlib, shutil, subprocess, sys
import pytest
ROOT = pathlib.Path(__file__).resolve().parents[1]; FIRST = ROOT / "first-rules"
spec = importlib.util.spec_from_file_location("first_check", FIRST / "check.py"); C = importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
EXAMPLE = FIRST / "root-was-refused"


@pytest.mark.parametrize("d", C.folders(), ids=lambda d: d.name)
def test_every_first_rule(d): assert C.check(d) == []


@pytest.mark.parametrize("d", C.folders(), ids=lambda d: d.name)
def test_a_sigma_tool_reads_it(d):
    from sigma.collection import SigmaCollection
    assert not SigmaCollection.from_yaml((d / "rule.yml").read_text()).errors


def test_no_id_twice():
    ids = [C.yaml.safe_load((d / "rule.yml").read_text())["id"] for d in C.folders()]; assert len(set(ids)) == len(ids)


def test_the_template_says_what_is_missing():
    bad = "\n".join(C.check(FIRST / "_template")); assert "YOUR" in bad and "id has to be a new one" in bad and bad.count("why.md") == 3


def test_the_check_sees_mistakes(tmp_path):
    def broken(file, old, new):
        d = tmp_path / "x"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(EXAMPLE, d); t = (d / file).read_text(); assert old in t
        (d / file).write_text(t.replace(old, new)); return "\n".join(C.check(d))
    assert "the rule says silence" in broken("rule.yml", "type: Root", "type: root-user") and "cannot be run" in broken("rule.yml", "refused and root", "refused and rooot")
    assert "may be real" in broken("events.jsonl", "203.0.113.9", "8.8.8.8") and "may be real" in broken("why.md", "The owner who", "owner@company.org who")
    assert "made is one of" in broken("events.jsonl", "Synthetic", "Our company") and "no author" in broken("rule.yml", "author: No, Wait.", "author:")
    assert "What gets past it" in broken("why.md", "## What gets past it", "## More") and "YAML" in broken("rule.yml", "title: The", "title: [The")
    d = tmp_path / "y"; shutil.copytree(EXAMPLE, d); (d / "events.jsonl").write_text("nonsense\n"); assert "line 1" in "\n".join(C.check(d))


def test_the_numbers_of_the_article():
    run = lambda *a: subprocess.run([sys.executable, FIRST / "check.py", *a], capture_output=True, text=True, cwd=ROOT)
    r = run("root-was-refused", "catch/002-no-second-lock/events/sign-ins.jsonl"); assert r.returncode == 0 and "4 of 42 events" in r.stdout and r.stdout.count("refused") == 4
    assert run("root-was-refused").stdout == "root-was-refused: ready to send\n" and "No, Wait.: The Root Account" in run("--names").stdout and run("nothing-here").returncode == 2
