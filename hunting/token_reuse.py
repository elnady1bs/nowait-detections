#!/usr/bin/env python3
"""Is one token being used in more places than it was meant for? Reads a gateway
or service access log where each line records which service was called and what
the presented token was minted for (its aud claim) and its id. It flags two
shapes: a token used at a service that is not its audience, and a single token
presented to many different services. It reads a log and changes nothing.

  token_reuse.py access.jsonl

Each line is JSON with at least: service (the one that was called), aud (the
token's audience claim), and jti or sub (to tell one token from another). A token
whose aud does not match the service it reached is replay; a token that reaches
many services is a passport where there should be a ticket.
"""
import argparse, json, sys

def load(path):
    out = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if ln:
            try: out.append(json.loads(ln))
            except ValueError: pass
    return out

def _aud_list(e):
    a = e.get("aud")
    return a if isinstance(a, list) else ([a] if a else [])

def look(events, fanout=3):
    cross, by_token = [], {}
    for e in events:
        svc = e.get("service")
        tok = e.get("jti") or e.get("sub") or e.get("token")
        if not svc or tok is None: continue
        auds = _aud_list(e)
        # a token reaching a service that is not in its audience
        if auds and svc not in auds:
            cross.append({"token": tok, "service": svc, "aud": auds,
                          "when": e.get("t") or e.get("time")})
        by_token.setdefault(tok, {"services": set(), "auds": set()})
        by_token[tok]["services"].add(svc)
        for a in auds: by_token[tok]["auds"].add(a)
    passports = [{"token": t, "services": sorted(v["services"]),
                  "minted_for": sorted(v["auds"])}
                 for t, v in by_token.items() if len(v["services"]) >= fanout]
    passports.sort(key=lambda r: -len(r["services"]))
    return {"cross_audience": cross, "passports": passports}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--fanout", type=int, default=3, help="services before a token looks like a passport")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    r = look(load(a.log), a.fanout)
    if a.json:
        print(json.dumps(r, indent=2)); return
    for c in r["cross_audience"]:
        print(f"! token {c['token']} reached {c['service']}, minted for {c['aud']}")
    for p in r["passports"]:
        print(f"~ token {p['token']} reached {len(p['services'])} services: {', '.join(p['services'][:6])}")
    if not r["cross_audience"] and not r["passports"]:
        print("No token reached a service outside its audience.")

if __name__ == "__main__":
    main()
