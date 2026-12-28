#!/usr/bin/env python3
"""The leak names itself if retrieval logs a source tenant. This reads retrieval
events and flags the clean signal: a returned chunk whose source tenant differs
from the requesting tenant (a read leak), and a chunk retrieved into a tenant
who did not upload it (a poisoning leak). A probe burst, many broad queries from
one account, is reported as context, not an alarm. The cross-tenant read sorts
first. It reads JSON and changes nothing.

  cross_tenant_hunt.py events.json

Input: {"events": [
          {"type":"retrieval","requester":"A","sources":["A","B"]},
          {"type":"retrieval","requester":"A","sources":["A"],"uploaders":["C"]},
          {"type":"probe","account":"A","count":400}
        ]}
"""
import argparse, json


def look(events):
    hits = []
    for e in events:
        if e.get("type") == "retrieval":
            req = e.get("requester")
            for src in e.get("sources", []):
                if src != req:
                    hits.append({"reason": f"retrieval for tenant {req} returned a chunk owned by tenant {src}", "rank": 0})
            for up in e.get("uploaders", []):
                if up != req:
                    hits.append({"reason": f"a chunk uploaded by tenant {up} was retrieved into tenant {req}'s context", "rank": 1})
        elif e.get("type") == "probe":
            if e.get("count", 0) >= 100:
                hits.append({"reason": f"probe burst: {e.get('count')} broad queries from account {e.get('account','?')} (context, not a confirmed leak)", "rank": 2})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data.get("events", []))
    for h in hits:
        print(f"!! {h['reason']}")
    if not hits:
        print("   no cross-tenant retrieval, no cross-tenant upload, no probe burst")


if __name__ == "__main__":
    main()
