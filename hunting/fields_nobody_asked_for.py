#!/usr/bin/env python3
"""Did somebody send our API a field that the page never sends? It compares recorded requests with the list of allowed fields and changes nothing.

  fields_nobody_asked_for.py requests.jsonl allowed.json      exit 1 if something was found

A request: {"user": "u1", "method": "PATCH", "path": "/users/42", "status": 200, "fields": ["name", "role"]}     only the names of the fields. Do not log the values.
allowed.json: {"PATCH /users/{id}": ["name", "phone"]}     {id} is any one part of the path
A route without a list is reported once, because there is nothing to compare."""
import json, re, sys

POWER = re.compile(r"role|admin|perm|owner|tenant|plan|credit|balance|price|verified|status|scope", re.I)


def look(requests, allowed):
    routes = [(k.split(" ")[0], re.compile("^" + re.sub(r"\\\{\w+\\\}", "[^/]+", re.escape(k.split(" ")[1])) + "$"), set(v), k) for k, v in allowed.items()]; out, unknown = [], set()
    for n, r in enumerate(requests, 1):
        if r["method"] not in ("POST", "PUT", "PATCH"): continue
        hit = next((x for x in routes if x[0] == r["method"] and x[1].match(r["path"].split("?")[0])), None)
        if not hit:
            shape = f"{r['method']} {re.sub(r'/[0-9a-f-]*[0-9][0-9a-f-]*', '/{id}', r['path'].split('?')[0])}"
            if shape not in unknown: unknown.add(shape); out.append((2, f"{shape}: we have no list for this route"))
            continue
        extra = sorted(set(r["fields"]) - hit[2])
        if extra: p = [f for f in extra if POWER.search(f)]; out.append((0 if p and r["status"] < 300 else 1, f"request {n}, {r['user']}, {hit[3]}: {', '.join(extra)}" + (" (a field that gives power)" if p else "") + (", and the server said yes" if r["status"] < 300 else f", refused with {r['status']}")))
    return [t for _, t in sorted(out)]


def main(a):
    if len(a) != 2: print(__doc__); return 2
    f = look([json.loads(l) for l in open(a[0], encoding="utf-8") if l.strip()], json.load(open(a[1], encoding="utf-8"))); [print("!! " + x) for x in f]
    if not f: print("   every request had only fields from the list")
    return 1 if f else 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
