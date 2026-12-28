import importlib.util, json, pathlib, subprocess
R = pathlib.Path(__file__).parent.parent


def load(p):
    s = importlib.util.spec_from_file_location(p.stem, p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


reach, trust, email, lab = (load(R / p) for p in ("hunting/build_reach.py", "hunting/aws_trust_check.py", "hunting/bot_new_email.py", "lab/build-keys/run.py"))
g = lambda d, *a, who=("Shop Bot", "bot@example.com"): subprocess.run(["git", "-C", str(d), "-c", f"user.name={who[0]}", "-c", f"user.email={who[1]}", "-c", "commit.gpgsign=false", *a], check=True, capture_output=True)

SAFE = """on: {push: {branches: [main]}}
jobs:
  test: {runs-on: x, steps: [{run: make test}]}
  release:
    runs-on: x
    environment: release
    permissions: {id-token: write}
    steps: [{run: ./sign, env: {K: "${{ secrets.SIGN }}"}}]
"""
PROBE = """name: docs-check
on: push
permissions: {id-token: write}
jobs:
  docs: {runs-on: x, steps: [{run: echo, env: {A: "${{ toJSON(secrets) }}"}}]}
"""


def repo(tmp):
    g(tmp, "init", "-q", "-b", "main"); w = tmp / ".github/workflows"; w.mkdir(parents=True); (w / "ci.yml").write_text(SAFE); g(tmp, "add", "."); g(tmp, "commit", "-qm", "one")
    g(tmp, "checkout", "-qb", "probe-1"); (w / "docs.yml").write_text(PROBE); g(tmp, "add", "."); g(tmp, "commit", "-qm", "docs", who=("Shop Bot", "bot@other.example")); g(tmp, "checkout", "-q", "main"); return tmp


def test_reach(tmp_path):
    r = repo(tmp_path); all_ = reach.scan(str(r)); new = reach.scan(str(r), True)
    assert [(x["job"], x["env"]) for x in all_] == [("release", "release"), ("docs", None)]
    assert len(new) == 1 and new[0]["ref"] == "probe-1" and new[0]["why"] == ["ALL SECRETS", "cloud token (id-token: write)"]
    assert reach.jobs("on: push\njobs: {a: {uses: o/r/.github/workflows/x.yml@b, secrets: inherit}}")[0]["why"][0].startswith("ALL SECRETS, handed")
    assert reach.jobs("on: push\njobs: {a: {steps: [{run: hi, env: {T: '${{ secrets.GITHUB_TOKEN }}'}}]}}") == []
    assert reach.jobs("on: push\njobs: {a: {steps: [{env: {T: \"${{ secrets['X-1'] }}\"}}]}}")[0]["why"] == ["X-1"]


def test_email(tmp_path):
    known, bad = email.strange(str(repo(tmp_path)), ["bot"], "main")
    assert known == {"Shop Bot": {"bot@example.com": 1}} and [b[2] for b in bad] == ["bot@other.example"]


def policy(op, sub, aud=True):
    c = {op: {trust.HOST + ":sub": sub}}
    if aud: c.setdefault("StringEquals", {})[trust.HOST + ":aud"] = "sts.amazonaws.com"
    return {"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::1:oidc-provider/" + trust.HOST}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": c}]}


def inside(p, **k):
    return [r["who"] for r in trust.check(p, "acme/shop", **k)[0] if r["in"]]


def test_trust():
    assert inside(policy("StringEquals", "repo:acme/shop:environment:production")) == ["a job in the environment production"]
    assert "a new branch called probe-1" in inside(policy("StringLike", "repo:acme/shop:*")) and "a pull request" in inside(policy("StringLike", "repo:acme/shop:*"))
    assert "another repository of the same owner" in inside(policy("StringLike", "repo:acme/*"))
    assert "a stranger" in inside(policy("StringLike", "*"))
    new = "repo:acme@12/shop@34:environment:production"
    assert inside(policy("StringEquals", new), ids=("12", "34")) == ["a job in the environment production (with ids)"]
    assert not any("ids" in x for x in inside(policy("StringLike", "repo:acme/shop:*"), ids=("12", "34")))
    assert inside(policy("StringEquals", "repo:acme/shop:*")) == []  # a star in StringEquals is only a star
    assert trust.check({"Statement": []}, "a/b")[2] == 0


def test_lab():
    rows = lab.main(); assert [r[1:4] for r in rows] == [(True, True, True), (True, False, False), (True, True, False), (True, False, False)]
