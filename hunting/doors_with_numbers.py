#!/usr/bin/env python3
"""Which doors of our API take a number from outside? Reads an OpenAPI file and makes the list that somebody has to go through. No network.

  doors_with_numbers.py openapi.yaml
  doors_with_numbers.py openapi.yaml --plan > doors.json      a start for policy/two_customers.py

A door is one method on one path. It is on the list when the caller gives it a number or a name: in the path, behind the question mark, or in the body.
The file says what the API promises. It does not say if the question "is this yours?" is asked. That is why you need the test after it. And doors that are not in the file are not on the list. Compare it with your access log.
"""
import argparse, json, re, sys

ID = re.compile(r"(^|[_-])(id|ids|uuid|guid|no|nr|number|key|ref|code|account|customer|user|order|invoice|tenant|email|phone)$", re.I)
snake = lambda n: re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", n)
isid = lambda n: bool(ID.search(snake(n)))


def load(f):
    t = open(f, encoding="utf-8-sig").read()
    try: return json.loads(t)
    except ValueError:
        try: import yaml
        except ImportError: sys.exit("This is a YAML file. Please install pyyaml, or save it as JSON.")
        return yaml.safe_load(t)


def ref(d, x, n=0):
    while isinstance(x, dict) and "$ref" in x and n < 20:
        k = d
        for p in x["$ref"].removeprefix("#/").split("/"): k = (k or {}).get(p.replace("~1", "/").replace("~0", "~"), {})
        x, n = k, n + 1
    return x or {}


def fields(d, s, depth=0):
    """names of ids in a body, three levels deep"""
    s = ref(d, s); out = []
    if depth > 3: return out
    for part in s.get("allOf", []) + s.get("oneOf", []) + s.get("anyOf", []): out += fields(d, part, depth + 1)
    for n, v in (s.get("properties") or {}).items():
        v = ref(d, v)
        if isid(n) and v.get("type") != "object": out.append((n, v.get("items", v)))
        out += fields(d, v, depth + 1)
    if s.get("type") == "array": out += fields(d, s.get("items", {}), depth + 1)
    return out


def look(d):
    out = []
    for path, item in (d.get("paths") or {}).items():
        item = ref(d, item)
        for m in ("get", "post", "put", "patch", "delete"):
            if m not in item: continue
            o = item[m]; ids = []
            for p in (item.get("parameters") or []) + (o.get("parameters") or []):
                p = ref(d, p); sch = ref(d, p.get("schema", p))
                if p.get("in") == "path" or (p.get("in") in ("query", "header") and isid(p.get("name", ""))): ids.append((p["name"], p["in"], sch))
                if p.get("in") == "body": ids += [(n, "body", v) for n, v in fields(d, p.get("schema", {}))]
            for c in (ref(d, o.get("requestBody", {})).get("content") or {}).values(): ids += [(n, "body", v) for n, v in fields(d, c.get("schema", {})) if (n, "body") not in {(a, b) for a, b, _ in ids}]
            if not ids: continue
            sec = o.get("security", d.get("security")); login = bool(sec) and {} not in sec
            ok = {str(r) for r in (o.get("responses") or {})}; why = []
            if not login: why.append("no login in the file")
            if m != "get": why.append("it changes something")
            if any(v.get("type") in ("integer", "number") for _, _, v in ids): why.append("numbers that can be counted")
            if not ok & {"403", "404", "4XX", "default"}: why.append("the file knows no refusal")
            if o.get("deprecated") or re.search(r"/(v0|old|legacy|beta|test)(/|$)", path, re.I): why.append("an old door")
            if any(w == "body" for _, w, _ in ids): why.append("the number is in the body, where nobody looks")
            out.append({"door": f"{m.upper()} {path}", "ids": [f"{n} ({w})" for n, w, _ in ids], "why": why, "method": m.upper(), "path": path, "body": [n for n, w, _ in ids if w == "body"], "query": [n for n, w, _ in ids if w == "query"]})
    return sorted(out, key=lambda r: ("no login in the file" not in r["why"], -len(r["why"]), r["door"]))


def plan(R):
    ids = sorted({x.split(" (")[0] for r in R for x in r["ids"]}); own = lambda w: {i: f"PUT THE {w} HERE" for i in ids}
    doors = [{"name": r["door"], "method": r["method"], "path": r["path"] + ("?" + "&".join(f"{q}={{{q}}}" for q in r["query"]) if r["query"] else ""), **({"body": {b: "{" + b + "}" for b in r["body"]}} if r["body"] else {})} for r in R]
    return {"url": "https://YOUR-TEST-SYSTEM", "a": {"headers": {"Authorization": "Bearer TEST-CUSTOMER-A"}, "own": own("ID OF A")}, "b": {"headers": {"Authorization": "Bearer TEST-CUSTOMER-B"}, "own": own("ID OF B")}, "doors": doors}


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--plan", action="store_true"); a = a.parse_args()
    d = load(a.file); R = look(d if isinstance(d, dict) else {})
    if a.plan: print(json.dumps(plan(R), indent=2)); return
    if not R: sys.exit("No door in this file takes a number. Is it the right file?")
    for r in R: print(f"{r['door']}\n    takes: {', '.join(r['ids'])}\n    {'; '.join(r['why']) or 'nothing special'}")
    print(f"\n{len(R)} doors take a number or a name from outside. For each one somebody has to answer: where in the code do we ask if it belongs to the caller?")


if __name__ == "__main__":
    main()
