"""Every rule has its author in the file, and stands in a place that the table in README.md puts under the Detection Rule License 1.1."""
import fnmatch, hashlib, pathlib
import yaml
ROOT = pathlib.Path(__file__).resolve().parents[1]
TABLE = (ROOT / "README.md").read_text().split("## License", 1)[1]
# The places of the table, as patterns. A star is one folder or one file.
RULES = ["sigma/*.yml", "catch/*/rule.yml", "catch/*/history/*.yml", "first-rules/*/rule.yml"]
WITH_THEM = ["catch/*/siem/*.txt", "catch/*/*.md", "catch/*/pack.json", "first-rules/*/why.md"]
under = lambda p, places: any(len(p.split("/")) == len(x.split("/")) and all(map(fnmatch.fnmatch, p.split("/"), x.split("/"))) for x in places)


def found():
    """Every YAML file with a detection in it, wherever it is."""
    for f in sorted(ROOT.rglob("*.y*ml")):
        if {".git", "node_modules"} & set(f.parts): continue
        try: r = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError: continue
        if isinstance(r, dict) and "detection" in r: yield f.relative_to(ROOT).as_posix(), r


def test_no_rule_is_without_author_and_licence():
    all_rules = dict(found()); assert len(all_rules) >= 312
    for p, r in all_rules.items():
        assert isinstance(r.get("author"), str) and r["author"].strip(), f"{p}: no author"
        assert under(p, RULES), f"{p}: the table in README.md does not name this place"
        assert r.get("license", "DRL-1.1") == "DRL-1.1", f"{p}: another licence"
        if p.startswith(("sigma/", "catch/")): assert r["author"] == "No, Wait.", p


def test_the_table_names_the_places():
    row = next(l for l in TABLE.splitlines() if l.startswith("| **The rules**")); assert "(LICENSE.Detection.Rules.md)" in row
    for word in ("sigma/*.yml", "catch/", "rule.yml", "history/", "siem/", "*.md", "pack.json", "first-rules/", "why.md"): assert f"`{word}`" in row, word


def test_the_readme_of_each_pack_names_the_licence_of_the_rule():
    # The site links to these folders. "Licence: MIT" stands there behind the evidence, and it is only for the log lines.
    all_packs = sorted((ROOT / "catch").glob("[0-9]*/README.md")); assert len(all_packs) == 94
    for f in all_packs:
        lines = f.read_text().splitlines(); at = [i for i, l in enumerate(lines) if l.startswith("Evidence: ")]; assert len(at) == 1, f.parent.name
        assert lines[at[0] + 2] == "The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.", f.parent.name


def test_each_file_of_a_pack_belongs_to_one_row():
    for f in (ROOT / "catch").glob("[0-9]*/**/*"):
        p = f.relative_to(ROOT).as_posix()
        if f.is_file() and "__pycache__" not in p: assert under(p, RULES + WITH_THEM) or "/events/" in p or p.endswith(".py"), f"{p}: which licence?"


def test_the_licence_is_word_for_word():
    # SigmaHQ/Detection-Rule-License, commit bcbdc605172d00390572cd774ba395ec9e975dfc
    assert hashlib.sha256((ROOT / "LICENSE.Detection.Rules.md").read_bytes()).hexdigest() == "d5f4c36a0528e01cfdd9e4fc60879201d3af49b41c520200643d321fe53da5f9"
    assert (ROOT / "LICENSE").read_text().startswith("MIT License")
