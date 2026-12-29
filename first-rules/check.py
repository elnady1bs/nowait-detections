#!/usr/bin/env python3
"""Checks the folders of first rules and says in plain words what is missing. It reads files and sends nothing.

  python3 first-rules/check.py                       every folder
  python3 first-rules/check.py my-rule               only first-rules/my-rule
  python3 first-rules/check.py --names               who wrote which rule
  python3 first-rules/check.py my-rule events.jsonl  your rule over another file, one event in each line

The tests on GitHub call the same check. Needs two packages: pip install pyyaml pysigma. Exit code: 0 all good, 1 something to repair, 2 the call was wrong."""
import datetime, ipaddress, json, pathlib, re, sys, uuid
try: import yaml
except ImportError: sys.exit("A package is missing. Please run: pip install pyyaml pysigma")
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parent; sys.path.insert(0, str(ROOT / "catch"))
import reader
NEED = ["title", "id", "status", "description", "references", "author", "date", "logsource", "detection", "falsepositives", "level"]
LEVELS = ["informational", "low", "medium", "high", "critical"]; STATUS = ["experimental", "test", "stable", "deprecated", "unsupported"]
MADE = {"Synthetic", "Recorded in my lab", "Public dataset"}
HEADS = ["## What it finds", "## What looks like it and is honest", "## What gets past it"]
OWN = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
folders = lambda: sorted(d for d in HERE.iterdir() if d.is_dir() and not d.name.startswith(("_", ".")))


class Unreadable(Exception): """A sentence for the person who wrote the file."""


def text_of(path):
    """The text of a file. An older Notepad puts an invisible mark at the beginning, and utf-8-sig takes it away."""
    if not path.is_file(): raise Unreadable(f"{path.name} is missing")
    try: return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError: raise Unreadable(f"{path.name} is not saved as UTF-8. In your editor choose “Save as”, and there the encoding UTF-8") from None


def rule_of(d):
    text = text_of(d / "rule.yml")
    try: r = yaml.safe_load(text)
    except yaml.YAMLError as e: raise Unreadable(f"rule.yml cannot be read as YAML: {str(e).splitlines()[0]}. Look at the blanks at the beginning of the lines") from None
    except ValueError as e: raise Unreadable(f"rule.yml has a date that does not exist: {e}") from None
    if not isinstance(r, dict): raise Unreadable("rule.yml is empty, or it has no names with a colon")
    return r


def fires(r, event):
    """Yes or no. Whatever goes wrong inside becomes a sentence."""
    try: return reader.fires(r, event)
    except Exception as x: raise Unreadable(f"the rule cannot be run: {type(x).__name__ + ', ' if not isinstance(x, ValueError) else ''}{x}") from None


def same_id(d, own):
    """The other rules of this repository that have this id already."""
    found = []
    for f in sorted([*HERE.glob("*/rule.yml"), *(ROOT / "catch").glob("*/**/*.yml"), *(ROOT / "sigma").glob("*.yml")]):
        if f.resolve() == (d / "rule.yml").resolve(): continue
        m = re.search(r"^id:\s*['\"]?([0-9a-fA-F-]{36})", f.read_text(encoding="utf-8-sig", errors="replace"), re.M)
        if m and m[1].lower() == own: found.append(f.relative_to(ROOT).as_posix())
    return found


def head(d, r):
    """The upper part of the rule: the words and forms that Sigma allows."""
    bad = [f"rule.yml has no {k}" for k in NEED if not r.get(k)]
    for k in ("title", "description", "author"):
        if r.get(k) and not isinstance(r[k], str): bad.append(f"{k} has to be text. Put it in quotes")
    for k in ("references", "falsepositives", "tags"):
        if r.get(k) and not (isinstance(r[k], list) and all(isinstance(x, str) for x in r[k])): bad.append(f"{k} is a list of texts: each one on its own line, with a dash in front")
    for k, allowed in (("level", LEVELS), ("status", STATUS)):
        if r.get(k) and str(r[k]).lower() not in allowed: bad.append(f"{k} is one of {', '.join(allowed)}. You wrote: {r[k]}")
    if r.get("date"):
        try: ok = len(str(r["date"])) == 10 and bool(datetime.date.fromisoformat(str(r["date"])))
        except ValueError: ok = False
        if not ok: bad.append(f"date is written like 2026-12-29: year, month, day. You wrote: {r['date']}")
    try: own = str(uuid.UUID(str(r.get("id"))))
    except ValueError: bad.append("id has to be a new one: python3 -c 'import uuid; print(uuid.uuid4())'")
    else: bad += [f"id is already taken by {f}. Make a new one: python3 -c 'import uuid; print(uuid.uuid4())'" for f in same_id(d, own)]
    if r.get("logsource") and not (isinstance(r["logsource"], dict) and {"product", "service", "category"} & set(r["logsource"])): bad.append("logsource needs a product, a service or a category")
    return bad


def sigma(text):
    """The same tool that others use for Sigma. It knows more than our own list."""
    try: from sigma.collection import SigmaCollection
    except ImportError: sys.exit("A package is missing. Please run: pip install pyyaml pysigma")
    try:
        for rule in SigmaCollection.from_yaml(text).rules:
            for c in rule.detection.parsed_condition: c.parsed
    except Exception as x: return [f"the Sigma tool does not accept the rule: {str(x).splitlines()[0] if str(x) else type(x).__name__}"]
    return []


def lines(path):
    """[(number, event or None)]: None is a line that is not one JSON object."""
    out = []
    for n, text in enumerate(text_of(path).splitlines(), 1):
        if not text.strip(): continue
        try: e = json.loads(text)
        except ValueError: e = None
        out.append((n, e if isinstance(e, dict) else None))
    return out


def private(text):
    """Things that may belong to a real person or company."""
    found = []
    for a in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text):
        try: ip = ipaddress.ip_address(a)
        except ValueError: continue
        if not any(ip in n for n in OWN): found.append(a)
    found += [m for m in re.findall(r"[\w.+-]+@[\w.-]+", text) if not re.search(r"[@.]example(\.com|\.org|\.net)?$|\.test$", m)]
    return found + re.findall(r"\bA[KS]IA[A-Z0-9]{16}\b", text)


def check(d):
    """What has to be repaired in one folder, as sentences."""
    T, bad = {}, []
    for f in ("rule.yml", "events.jsonl", "why.md"):
        try: T[f] = text_of(d / f)
        except Unreadable as x: bad.append(str(x))
    if bad: return bad
    try: r = rule_of(d)
    except Unreadable as x: return [str(x)]
    if "YOUR" in T["rule.yml"]: bad.append("rule.yml still has YOUR ... in it")
    bad += head(d, r)
    why = T["why.md"]
    for h in HEADS:
        part = why.split(h, 1)[1].split("\n## ", 1)[0].strip() if h in why else ""
        if len(part.split()) < 5 or "YOUR" in part: bad.append(f"why.md: write at least one sentence under “{h[3:]}”")
    E = lines(d / "events.jsonl"); told = {True: 0, False: 0}
    for f in T:
        for x in private(T[f]): bad.append(f"{f}: {x} may be real. Use 192.0.2.1, name@example.com or a made-up key")
    if not isinstance(r.get("detection"), dict) or "condition" not in r["detection"]: return bad + ["detection needs a condition"]
    for n, e in E:
        if e is None or not isinstance(e.get("event"), dict) or not isinstance(e.get("fires"), bool) or not e.get("what"): bad.append(f"events.jsonl line {n}: it needs what, made, fires (true or false) and event"); continue
        if e.get("made") not in MADE: bad.append(f"events.jsonl line {n}: made is one of {', '.join(sorted(MADE))}")
        told[e["fires"]] += 1
        try: hit = fires(r, e["event"])
        except Unreadable as x: return bad + [str(x)]
        if hit != e["fires"]: bad.append(f"events.jsonl line {n}, “{e['what']}”: you say {'it fires' if e['fires'] else 'silence'}, and the rule says {'it fires' if hit else 'silence'}")
    if told[True] < 2: bad.append("events.jsonl: two events where the rule has to fire, please")
    if told[False] < 2: bad.append("events.jsonl: two events where it has to stay silent, please")
    return bad or sigma(T["rule.yml"])


def main(a):
    if a == ["--names"]:
        for d in folders():
            try: r = rule_of(d); print(f"{r.get('author')}: {r.get('title')} (first-rules/{d.name})")
            except Unreadable as x: print(f"first-rules/{d.name}: {x}")
        return 0
    if len(a) > 2 or (a and not (HERE / a[0]).is_dir()): print(__doc__); return 2
    if len(a) == 2:
        path = pathlib.Path(a[1])
        if not path.is_file(): print(f"There is no file {a[1]}"); return 2
        try: E = [(n, e["event"] if isinstance(e.get("event"), dict) else e, e.get("what", "")) for n, e in lines(path) if e]
        except Unreadable as x: print(x); return 2
        if not E: print(f"No events in {path.name}. We expect one JSON object in each line."); return 2
        try:
            r = rule_of(HERE / a[0])
            if not isinstance(r.get("detection"), dict) or "condition" not in r["detection"]: raise Unreadable("detection needs a condition")
            hits = [(n, w) for n, e, w in E if fires(r, e)]
        except Unreadable as x: print(f"{a[0]}: {x}"); return 1
        print(f"{r.get('title')}: {len(hits)} of {len(E)} events")
        for n, w in hits: print(f"  line {n}  {w}")
        return 0
    wrong = 0
    for d in ([HERE / a[0]] if a else folders()):
        bad = check(d); wrong += bool(bad); print(f"{d.name}: {'ready to send' if not bad else str(len(bad)) + ' to repair'}")
        for b in bad: print(f"  - {b}")
    return 1 if wrong else 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
