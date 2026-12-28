import base64, pathlib
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
pa = load("hunting/pin_actions.py")
sd = load("hunting/secret_dump_in_logs.py")
lab = load("lab/moved-tag/run.py")

SHA = "8ade135a41bc03ea155e62e844d188df1ea18608"


def test_classify():
    assert pa.classify(SHA) == "sha"
    assert pa.classify("v45") == "tag"
    assert pa.classify("main") == "tag"
    assert pa.classify("abc1234") == "short-sha"


WF = f"""
jobs:
  build:
    steps:
      - uses: actions/checkout@{SHA}
      - uses: tj-actions/changed-files@v45
      - uses: actions/setup-node@v4
      - uses: ./local
      - uses: docker://alpine:3
      - uses: step-security/harden-runner@{SHA} # v2
"""


def test_scan_finds_third_party_tag():
    rows = pa.scan_text(WF)
    by = {r["uses"]: r for r in rows}
    assert by["tj-actions/changed-files"]["pin"] == "tag"
    assert by["tj-actions/changed-files"]["first_party"] is False
    assert by["actions/checkout"]["pin"] == "sha"
    assert by["step-security/harden-runner"]["pin"] == "sha"  # trailing comment stripped
    # local and docker are not treated as tag-pinned actions
    assert "./local" not in by and "docker://alpine:3" not in by


def test_trailing_comment_is_stripped():
    rows = pa.scan_text(f"      - uses: foo/bar@{SHA} # v1.2.3")
    assert rows[0]["ref"] == SHA and rows[0]["pin"] == "sha"


def test_first_party_tag_is_flagged_but_not_a_gate_fail():
    # actions/setup-node@v4 is a tag, first-party -> flagged, does not fail the gate
    rows = pa.scan_text(WF)
    node = [r for r in rows if r["uses"] == "actions/setup-node"][0]
    assert node["pin"] == "tag" and node["first_party"] is True


def test_secret_dump_detector():
    assert sd.look("changed-files: a.py b.py\nDone") == []
    secrets = (b"AWS_ACCESS_KEY_ID=AKIAEXAMPLE1234567\n"
               b"AWS_SECRET=abcd/efgh+ijklmnopqrstuvwxyz0123456789\n"
               b"GITHUB_TOKEN=ghp_0123456789abcdef0123456789abcdef0123\n"
               b"NPM_TOKEN=npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n") * 2
    inner = base64.b64encode(secrets).decode()
    outer = base64.b64encode(inner.encode()).decode()
    hits = sd.look("Get changed files\nchanged-files: " + outer)
    assert len(hits) == 1 and hits[0]["length"] >= 120


def test_lab_moved_tag_changes_only_the_tag_pin():
    # resolve before and after moving the tag
    lab.registry["tj-actions/changed-files@v45"] = lab.GOOD_SHA
    good_before, _ = lab.resolve("tj-actions/changed-files@v45")
    sha_before, _ = lab.resolve(f"tj-actions/changed-files@{lab.GOOD_SHA}")
    lab.registry["tj-actions/changed-files@v45"] = lab.BAD_SHA
    good_after, _ = lab.resolve("tj-actions/changed-files@v45")
    sha_after, _ = lab.resolve(f"tj-actions/changed-files@{lab.GOOD_SHA}")
    assert good_before == lab.GOOD_SHA and good_after == lab.BAD_SHA   # the tag moved
    assert sha_before == lab.GOOD_SHA and sha_after == lab.GOOD_SHA    # the SHA did not
