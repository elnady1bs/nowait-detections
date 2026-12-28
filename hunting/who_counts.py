#!/usr/bin/env python3
"""Is somebody counting through our customers? Reads an access log and looks for two shapes: one caller with very many numbers, and one row of numbers that many callers walk together. No network.

  who_counts.py access.log                  one line of JSON for each request, or the usual log of nginx and Apache
  who_counts.py access.log --who user       which field says who is calling. Best: the customer after the login. Without it: the address

JSON names it understands: t/time/timestamp, who/user/sub/customer/session/ip/remote_addr, method, path/uri/url/request_uri, code/status, bytes/size.
A number in the body is not in an access log. If your API takes ids there, let the program write them into its own log, together with the caller.
"""
import argparse, collections, json, re, statistics, sys
from urllib.parse import parse_qsl, urlsplit

LINE = re.compile(r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<t>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<code>\d{3}) (?P<bytes>\d+|-)')
NUM, UID = re.compile(r"^\d{1,18}$"), re.compile(r"^(?=.*\d)[0-9a-fA-F]{8}-?([0-9a-fA-F]{4}-?){3}[0-9a-fA-F]{12}$|^[0-9a-f]{24,64}$")
pick = lambda d, *k: next((d[x] for x in k if d.get(x) not in (None, "", "-")), None)


def read(f, who=None):
    for l in open(f, encoding="utf-8", errors="replace"):
        l = l.strip()
        if l.startswith("{"):
            try: d = json.loads(l)
            except ValueError: continue
        elif m := LINE.match(l): d = m.groupdict()
        else: continue
        p = pick(d, "path", "uri", "url", "request_uri")
        if not p: continue
        b = str(pick(d, "bytes", "size", "body_bytes_sent") or 0)
        yield {"t": str(pick(d, "t", "time", "timestamp") or ""), "who": str((d.get(who) if who else pick(d, "who", "user", "sub", "customer", "session", "ip", "remote_addr")) or "nobody"), "method": d.get("method") or "GET", "path": p, "code": int(pick(d, "code", "status") or 0), "bytes": int(b) if b.isdigit() else 0}


def door(p):
    """/invoices/121/file?x=2 -> /invoices/{n}/file?x={n}, and the first number"""
    u = urlsplit(p); ids, out = [], []
    for s in u.path.split("/"):
        k = NUM.match(s) or UID.match(s); out.append("{n}" if k else s); k and ids.append(s)
    q = []
    for a, b in parse_qsl(u.query):
        k = (NUM.match(b) and a.lower() not in ("page", "limit", "offset", "size", "per_page", "v", "t", "_", "ts")) or UID.match(b); q.append(f"{a}={'{n}' if k else '*'}"); k and ids.append(b)
    return "/".join(out) + ("?" + "&".join(sorted(q)) if q else ""), ids[0] if ids else None


def row(ids):
    """How much of this walk is a row? 1.0: each next number is one or two away from the one before."""
    n = [int(i) for i in ids if NUM.match(i)]; s = [abs(b - a) for a, b in zip(n, n[1:]) if a != b]
    return sum(x <= 2 for x in s) / len(s) if len(s) >= 5 else 0.0


def look(E, many=20):
    D = collections.defaultdict(lambda: collections.defaultdict(list))
    for e in E:
        d, i = door(e["path"])
        if i: D[f"{e['method']} {d}"][e["who"]].append((i, e))
    out = []
    for d, W in D.items():
        n = {w: len({i for i, _ in x}) for w, x in W.items()}; usual = statistics.median(n.values()); limit = max(many, 10 * usual)
        for w, x in W.items():
            if n[w] < limit: continue
            ok = [(i, e) for i, e in x if 200 <= e["code"] < 300]; r = row([i for i, _ in x])
            out.append({"kind": "one caller", "door": d, "who": w, "ids": n[w], "got": len({i for i, _ in ok}), "refused": sum(e["code"] in (401, 403, 404) for _, e in x), "row": r, "usual": usual, "first": x[0][1]["t"], "last": x[-1][1]["t"], "bytes": sum(e["bytes"] for _, e in ok)})
        loud = {o["who"] for o in out if o["door"] == d}; rest = [(i, w, e) for w, x in W.items() if w not in loud for i, e in x]
        rest.sort(key=lambda y: (y[2]["t"], int(y[0]) if NUM.match(y[0]) else 0)); r = row([i for i, _, _ in rest]); callers = {w for _, w, _ in rest}; ids = {i for i, _, _ in rest}
        if len(callers) >= 5 and len(ids) >= many and r >= 0.6: out.append({"kind": "many callers, one row", "door": d, "who": f"{len(callers)} callers", "ids": len(ids), "got": len({i for i, _, e in rest if 200 <= e["code"] < 300}), "refused": sum(e["code"] in (401, 403, 404) for _, _, e in rest), "row": r, "usual": usual, "first": rest[0][2]["t"], "last": rest[-1][2]["t"], "bytes": sum(e["bytes"] for _, _, e in rest)})
    return sorted(out, key=lambda o: -o["got"])


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--who"); a.add_argument("--many", type=int, default=20); a = a.parse_args()
    E = list(read(a.file, a.who))
    if not E: sys.exit("No request that I can read in this file.")
    R = look(E, a.many)
    for o in R:
        print(f"{'GOT ANSWERS' if o['got'] else 'only refused'} {o['door']}\n    {o['who']} asked for {o['ids']} different numbers, a usual caller for {o['usual']:g}. {o['got']} were answered, {o['refused']} refused, {o['bytes']} bytes.\n    {'It is a row: ' + format(o['row'], '.0%') + ' of the steps go to the next number.' if o['row'] >= 0.5 else 'Not a row. Perhaps a list, or an honest program.'} {o['first']} to {o['last']}")
    print(f"\n{len(E)} requests, {len(R)} walks worth a look."); sys.exit(1 if any(o["got"] for o in R) else 0)


if __name__ == "__main__":
    main()
