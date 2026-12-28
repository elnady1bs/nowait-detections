#!/usr/bin/env python3
"""Does an endpoint return or accept more fields than the screen shows? This is
OWASP API3:2023: the API returns the whole object and the client hides fields
(excessive data exposure), or the API accepts whatever is sent (mass assignment).
This compares each endpoint's declared response fields to what the UI shows, and
its accepted fields to what the form offers, and flags the gaps. It reads JSON and
changes nothing.

  api_field_diff.py endpoints.json
  api_field_diff.py endpoints.json --gate   exit 1 on a returned-but-hidden or accepted-but-not-offered field

Input: {"endpoints": [{"path", "returns": [...], "shows": [...],
                      "accepts": [...], "offers": [...]}]}
"""
import argparse, json, sys

def grade(e):
    returns, shows = set(e.get("returns", [])), set(e.get("shows", []))
    accepts, offers = set(e.get("accepts", [])), set(e.get("offers", []))
    leaked = sorted(returns - shows)
    overbound = sorted(accepts - offers)
    flags = []
    if leaked:
        flags.append("returns but never shows: " + ", ".join(leaked))
    if overbound:
        flags.append("accepts but never offers: " + ", ".join(overbound))
    return {"path": e.get("path", "?"), "flags": flags,
            "dangerous": bool(leaked or overbound)}

def scan(endpoints):
    return [grade(e) for e in endpoints]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    eps = data.get("endpoints", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(eps):
        if r["flags"]:
            for f in r["flags"]:
                print(f"! {r['path']}: {f}")
            bad += 1
        else:
            print(f"  {r['path']}: response and input match the view")
    if a.gate and bad:
        print(f"\n{bad} endpoint(s) return or accept fields the UI never shows.")
        sys.exit(1)

if __name__ == "__main__":
    main()
