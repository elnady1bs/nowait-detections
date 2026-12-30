#!/usr/bin/env python3
"""Runs our rules over a log on your own computer. It reads, prints and sends nothing.

  python3 catch/catch.py                        what is in here
  python3 catch/catch.py 22 audit.log           one rule over one file, one JSON event in each line
  python3 catch/catch.py all events.jsonl       every rule
  python3 catch/catch.py --self-test            each rule over our own events

Needs PyYAML. The field names are the names of the raw log: CloudTrail, the audit log of Kubernetes, Sysmon event 1. If your SIEM renames fields, export the raw event.
Exit code: 0 nothing found, 1 something found, 2 the file could not be read as events."""
import datetime, json, pathlib, sys
import yaml
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import reader
PACKS = {json.loads((d / "pack.json").read_text())["no"]: d for d in sorted(HERE.glob("[01]*")) if (d / "pack.json").exists()}
load = lambda d, f="rule.yml": yaml.safe_load((d / f).read_text())


def events(path):
    bad = 0
    for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        if not line.strip(): continue
        try: e = json.loads(line)
        except ValueError: bad += 1; continue
        for x in (e.get("Records") if isinstance(e, dict) and isinstance(e.get("Records"), list) else [e]):
            if isinstance(x, dict): yield n, x.get("event", x)
    if bad: print(f"{bad} lines are not JSON and were skipped", file=sys.stderr)


def main(a):
    if not a:
        for no, d in PACKS.items():
            p = json.loads((d / "pack.json").read_text()); late = p["review"] < datetime.date.today().isoformat()
            print(f"{no:>4}  {p['title']}{'   STALE since ' + p['review'] if late else ''}\n      {p['hunt']['question']}")
        return 0
    if a == ["--self-test"]:
        for no, d in PACKS.items():
            for f in sorted(d.glob("events/*.jsonl")): E = list(events(f)); print(f"{no:>4}  {f.name:<26}{sum(reader.fires(load(d), e) for _, e in E):>3} of {len(E)}")
        return 0
    if len(a) != 2: print(__doc__); return 2
    if a[0] != "all" and (not a[0].isdigit() or int(a[0]) not in PACKS): print(f"There is no case {a[0]}. We have: {', '.join(map(str, PACKS))}"); return 2
    E, found = list(events(a[1])), 0
    if not E: print("No events in this file. We expect one JSON object in each line."); return 2
    for no, d in PACKS.items():
        if a[0] != "all" and int(a[0]) != no: continue
        r = load(d); hits = [(n, e) for n, e in E if reader.fires(r, e)]; found += len(hits)
        print(f"{r['title']}: {len(hits)} of {len(E)} events")
        for n, e in hits[:20]: print(f"  line {n}: {json.dumps(e, ensure_ascii=False)[:220]}")
        if len(hits) > 20: print(f"  and {len(hits) - 20} more")
        if hits: print(f"  Next: catch/{d.name}/triage.md")
    return 1 if found else 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
