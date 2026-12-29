#!/usr/bin/env python3
"""Checks the folders of first rules and says in plain words what is missing. It reads files and sends nothing.

  python3 first-rules/check.py                       every folder
  python3 first-rules/check.py my-rule               only first-rules/my-rule
  python3 first-rules/check.py --names               who wrote which rule
  python3 first-rules/check.py my-rule events.jsonl  your rule over another file, one event in each line

Needs PyYAML. Exit code: 0 all good, 1 something to repair, 2 the call was wrong."""
import ipaddress, json, pathlib, re, sys, uuid
import yaml
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parent; sys.path.insert(0, str(ROOT / "catch"))
import reader
NEED = ["title", "id", "status", "description", "references", "author", "date", "logsource", "detection", "falsepositives", "level"]
MADE = {"Synthetic", "Recorded in my lab", "Public dataset"}
HEADS = ["## What it finds", "## What looks like it and is honest", "## What gets past it"]
OWN = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
folders = lambda: sorted(d for d in HERE.iterdir() if d.is_dir() and not d.name.startswith(("_", ".")))


def lines(path):
    """[(number, event or None)]: None is a line that is not one JSON object."""
    out = []
    for n, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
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
    bad = [f"{f} is missing" for f in ("rule.yml", "events.jsonl", "why.md") if not (d / f).exists()]
    if bad: return bad
    try: r = yaml.safe_load((d / "rule.yml").read_text(encoding="utf-8"))
    except yaml.YAMLError as e: return [f"rule.yml cannot be read as YAML: {str(e).splitlines()[0]}. Look at the blanks at the beginning of the lines"]
    if not isinstance(r, dict): return ["rule.yml is empty"]
    bad += [f"rule.yml has no {k}" for k in NEED if not r.get(k)]
    if "YOUR" in (d / "rule.yml").read_text(encoding="utf-8"): bad.append("rule.yml still has YOUR ... in it")
    try: uuid.UUID(str(r.get("id")))
    except ValueError: bad.append("id has to be a new one: python3 -c 'import uuid; print(uuid.uuid4())'")
    why = (d / "why.md").read_text(encoding="utf-8")
    for h in HEADS:
        part = why.split(h, 1)[1].split("\n## ", 1)[0].strip() if h in why else ""
        if len(part.split()) < 5 or "YOUR" in part: bad.append(f"why.md: write at least one sentence under “{h[3:]}”")
    E = lines(d / "events.jsonl"); told = {True: 0, False: 0}
    for f in ("rule.yml", "events.jsonl", "why.md"):
        for x in private((d / f).read_text(encoding="utf-8")): bad.append(f"{f}: {x} may be real. Use 192.0.2.1, name@example.com or a made-up key")
    if not isinstance(r.get("detection"), dict) or "condition" not in r["detection"]: return bad + ["detection needs a condition"]
    for n, e in E:
        if e is None or not isinstance(e.get("event"), dict) or not isinstance(e.get("fires"), bool) or not e.get("what"): bad.append(f"events.jsonl line {n}: it needs what, made, fires (true or false) and event"); continue
        if e.get("made") not in MADE: bad.append(f"events.jsonl line {n}: made is one of {', '.join(sorted(MADE))}")
        told[e["fires"]] += 1
        try: hit = reader.fires(r, e["event"])
        except (ValueError, KeyError, IndexError, TypeError) as x: return bad + [f"the rule cannot be run: {x}"]
        if hit != e["fires"]: bad.append(f"events.jsonl line {n}, “{e['what']}”: you say {'it fires' if e['fires'] else 'silence'}, and the rule says {'it fires' if hit else 'silence'}")
    if told[True] < 2: bad.append("events.jsonl: two events where the rule has to fire, please")
    if told[False] < 2: bad.append("events.jsonl: two events where it has to stay silent, please")
    return bad


def main(a):
    if a == ["--names"]:
        for d in folders(): r = yaml.safe_load((d / "rule.yml").read_text(encoding="utf-8")); print(f"{r['author']}: {r['title']} (first-rules/{d.name})")
        return 0
    if len(a) > 2 or (a and not (HERE / a[0]).is_dir()): print(__doc__); return 2
    if len(a) == 2:
        r = yaml.safe_load((HERE / a[0] / "rule.yml").read_text(encoding="utf-8")); path = pathlib.Path(a[1])
        if not path.is_file(): print(f"There is no file {a[1]}"); return 2
        E = [(n, e.get("event", e), e.get("what", "")) for n, e in lines(path) if e]; hits = [(n, w) for n, e, w in E if reader.fires(r, e)]
        print(f"{r['title']}: {len(hits)} of {len(E)} events")
        for n, w in hits: print(f"  line {n}  {w}")
        return 0
    wrong = 0
    for d in ([HERE / a[0]] if a else folders()):
        bad = check(d); wrong += bool(bad); print(f"{d.name}: {'ready to send' if not bad else str(len(bad)) + ' to repair'}")
        for b in bad: print(f"  - {b}")
    return 1 if wrong else 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
