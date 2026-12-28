#!/usr/bin/env python3
"""Which program of ours calls another one that it never called before? Reads access logs of your services and compares them with older ones. No network.

  who_calls_whom.py today.jsonl --normal last-month.jsonl

One JSON line for each request. It knows the names of Istio and Envoy (downstream_peer_uri_san, authority, path, method, response_code, bytes_sent, start_time, user_agent) and plain ones (caller, service, path, status, bytes, time).
It reports: a new pair, a path with ../ in it, a caller without a name, and an address that nobody used before and that gave much back. Numbers in paths are taken out, so /orders/17 and /orders/18 are one address.
"""
import argparse, json, re, sys
from urllib.parse import unquote

g = lambda e, *k: next((str(e[x]) for x in k if e.get(x) not in (None, "", "-")), "")


def norm(p):
    p = p.split("?")[0]; return re.sub(r"/(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-fA-F]{16,})(?=/|$)", "/ID", p)


def dots(p):
    for _ in range(3): p = unquote(p)
    return bool(re.search(r"(^|[/\\])\.\.([/\\;]|$)", p.split("?")[0]))


def read(path):
    for l in open(path, encoding="utf-8-sig"):
        try: e = json.loads(l)
        except ValueError: continue
        if not isinstance(e, dict): continue
        c = g(e, "caller", "downstream_peer_uri_san", "source_principal"); c = re.sub(r"^spiffe://[^/]+/ns/([^/]+)/sa/(.+)$", r"\1/\2", c)
        yield {"t": g(e, "time", "start_time")[:19].replace("T", " "), "from": c, "to": g(e, "service", "authority").split(":")[0], "path": g(e, "path") or "/", "code": int(g(e, "status", "response_code") or 0), "bytes": int(g(e, "bytes", "bytes_sent") or 0), "tool": g(e, "user_agent")}


def look(ev, old, big=5):
    pair, addr, size = set(), set(), {}
    for e in old: pair.add((e["from"], e["to"])); a = (e["to"], norm(e["path"])); addr.add(a); size.setdefault(e["to"], []).append(e["bytes"])
    out = {}
    for e in ev:
        ok = e["code"] and e["code"] < 400; why = []
        if dots(e["path"]): why.append("the path walks up with ../" + (", and it got an answer" if ok else ""))
        if not e["from"]: why.append("the caller has no name")
        elif (e["from"], e["to"]) not in pair: why.append("these two never talked before")
        if (e["to"], norm(e["path"])) not in addr and ok:
            s = sorted(size.get(e["to"], [0])); mid = s[len(s) // 2]; why.append("nobody used this address before" + (f", and it gave {e['bytes'] // max(mid, 1)} times more than usual" if e["bytes"] > big * max(mid, 1) and e["bytes"] > 5000 else ""))
        if why:
            k = (e["from"] or "nobody", e["to"], norm(e["path"])); r = out.setdefault(k, {"first": e["t"], "n": 0, "ok": 0, "bytes": 0, "why": why, "tool": e["tool"]}); r["n"] += 1; r["ok"] += bool(ok); r["bytes"] += e["bytes"]
    for r in out.values(): w = " ".join(r["why"]); r["sure"] = bool(r["ok"]) and ("../" in w or "times more" in w or ("never talked" in w and "nobody used" in w))
    return dict(sorted(out.items(), key=lambda x: -x[1]["sure"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--normal", required=True, help="an older log, a month is good"); a = a.parse_args(); R = look(read(a.file), read(a.normal))
    for (f, t, p), r in R.items(): print(f"{'ACT NOW' if r['sure'] else 'ASK    '} {r['first']}  {f} -> {t}{p}   {r['n']} times, {r['ok']} with an answer, {r['bytes']} bytes, {r['tool'] or 'no tool name'}\n        " + "; ".join(r["why"]))
    if not R: print("Everybody talks to the same neighbours as before.")
    sys.exit(1 if any(r["sure"] for r in R.values()) else 0)


if __name__ == "__main__":
    main()
