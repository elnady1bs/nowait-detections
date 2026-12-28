#!/usr/bin/env python3
"""Did a VM's token become a project takeover? A VM reading its own token from the
metadata server is normal and constant, so we do not alert on that. We look in the
cloud audit log for the chain around a foothold: one identity suddenly enumerating
resources across the project, and, the durable step, a new service account key
created. This reads an exported audit log and flags those. It reads JSON and
changes nothing.

  project_takeover_hunt.py auditlog.json

Input: a list of events, each {"principal","method","time", ...}. Enumeration
methods look like list/get on resources; key creation is
CreateServiceAccountKey (or google.iam...CreateServiceAccountKey).
"""
import argparse, json, sys

ENUM_HINTS = (".list", ".get", ".aggregatedlist", "instances.list",
              "buckets.list", "serviceaccounts.list", "getiampolicy")
KEY_CREATE = ("createserviceaccountkey", "serviceaccountkeys.create")
ENUM_BURST = 5  # distinct enumeration calls from one principal = a sweep

def _method(e):
    return str(e.get("method") or e.get("methodName") or e.get("eventName") or "").lower()

def look(events, burst=ENUM_BURST):
    by_principal = {}
    for e in events:
        p = str(e.get("principal") or e.get("userIdentity") or e.get("authenticationInfo", {}).get("principalEmail") or "?")
        by_principal.setdefault(p, []).append(e)
    hits = []
    for p, evs in by_principal.items():
        enum = [e for e in evs if any(h in _method(e) for h in ENUM_HINTS)]
        keys = [e for e in evs if any(h in _method(e) for h in KEY_CREATE)]
        reasons = []
        if len(enum) >= burst:
            reasons.append(f"enumerated {len(enum)} resources across the project")
        if keys:
            reasons.append(f"created {len(keys)} new service account key(s)")
        if reasons:
            hits.append({"principal": p, "reasons": reasons,
                         "durable": bool(keys), "enum": len(enum)})
    hits.sort(key=lambda h: (not h["durable"], -h["enum"]))
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--burst", type=int, default=ENUM_BURST)
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    hits = look(events, a.burst)
    for h in hits:
        mark = "!!" if h["durable"] else "!"
        print(f"{mark} {h['principal']}: {'; '.join(h['reasons'])}")
    if not hits:
        print("  no enumeration burst or new key in this log")
    sys.exit(1 if any(h["durable"] for h in hits) else 0)

if __name__ == "__main__":
    main()
