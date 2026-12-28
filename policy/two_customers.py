#!/usr/bin/env python3
"""Can customer A open the door of customer B? Tries every door of your list on YOUR OWN test system, and says which one opens.

  two_customers.py doors.json

It sends real requests. Use a test system, two test customers and a written permission. It changes data if a door for changes is open, so only invented data may be there.
doors.json:
  {"url": "https://test.example.com",
   "a": {"headers": {"Authorization": "Bearer A"}, "own": {"invoice": "121"}},
   "b": {"headers": {"Authorization": "Bearer B"}, "own": {"invoice": "122"}},
   "doors": [{"name": "read an invoice", "method": "GET", "path": "/invoices/{invoice}"},
             {"name": "change it", "method": "POST", "path": "/invoices/{invoice}/address", "body": {"address": "test"}}]}
Each door is tried three times: A with his own number, which must work. A with the number of B, which must not. And nobody, without a login.
A door that is closed for the owner too proves nothing, so it is reported as BROKEN and not as safe. Put this into your build: the exit code is 1 if a door is open.
"""
import json, sys, urllib.error, urllib.request


def fill(x, own):
    if isinstance(x, str):
        for k, v in own.items():
            if x == "{" + k + "}": return v
            x = x.replace("{" + k + "}", str(v))
        return x
    return {k: fill(v, own) for k, v in x.items()} if isinstance(x, dict) else [fill(v, own) for v in x] if isinstance(x, list) else x


def ask(url, d, own, headers):
    body = json.dumps(fill(d["body"], own)).encode() if "body" in d else None
    r = urllib.request.Request(url.rstrip("/") + fill(d["path"], own), data=body, method=d.get("method", "GET"), headers={**({"Content-Type": "application/json"} if body else {}), **headers})
    try:
        with urllib.request.urlopen(r, timeout=20) as a: return a.status, a.read()
    except urllib.error.HTTPError as e: return e.code, e.read()


def full(status, body): return 200 <= status < 300 and body.strip() not in (b"", b"[]", b"{}", b"null")  # an empty answer is a polite no


def look(c):
    out = []
    for d in c["doors"]:
        own = ask(c["url"], d, c["a"]["own"], c["a"]["headers"]); other = ask(c["url"], d, c["b"]["own"], c["a"]["headers"]); nobody = ask(c["url"], d, c["b"]["own"], {})
        # The answer for the number of B may also be the data of A again. That is no leak.
        opened = full(*other) and other[1] != own[1]
        out.append({"door": d["name"], "own": own[0], "other": other[0], "nobody": nobody[0], "state": "OPEN TO ALL" if full(*nobody) else "OPEN" if opened else "BROKEN" if not full(*own) else "closed"})
    return out


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    R = look(json.load(open(sys.argv[1], encoding="utf-8")))
    for r in R: print(f"{r['state']:<12} {r['door']}: own {r['own']}, other customer {r['other']}, without a login {r['nobody']}")
    n = sum(r["state"].startswith("OPEN") for r in R); print(f"\n{len(R)} doors, {n} open for a stranger, {sum(r['state'] == 'BROKEN' for r in R)} where the owner himself got nothing."); sys.exit(1 if n else 0)


if __name__ == "__main__":
    main()
