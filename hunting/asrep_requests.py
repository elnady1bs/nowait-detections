#!/usr/bin/env python3
"""Did anyone roast an account? A domain controller logs event 4768 for a Kerberos
authentication ticket request; a request with pre-auth type 0 means the account
skipped pre-authentication, which is the AS-REP roast. This reads 4768 events and
flags the type-0 requests, and an account roasted many times. It reads JSON and
changes nothing.

  asrep_requests.py 4768.json

Each event: {"ts":"...","account":"...","pre_auth_type":0,"src_ip":"..."}
"""
import argparse, json, sys
from collections import Counter

def look(events):
    hits, by_src = [], Counter()
    for n, e in enumerate(events, 1):
        if str(e.get("pre_auth_type")) == "0":
            hits.append({"account": e.get("account", "?"), "src_ip": e.get("src_ip", "?")})
            by_src[e.get("src_ip", "?")] += 1
    return hits, by_src

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    hits, by_src = look(events)
    for h in hits:
        print(f"! AS-REQ pre-auth type 0 for {h['account']} from {h['src_ip']}")
    for src, n in by_src.items():
        if n >= 3:
            print(f"!! {src} roasted {n} accounts: looks like enumeration")
    if not hits:
        print("No pre-auth-type-0 request in the log.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
