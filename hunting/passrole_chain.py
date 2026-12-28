#!/usr/bin/env python3
"""Did a small role pass a big one? This reads CloudTrail events and flags the
escalation chain: a PassRole of a role more privileged than the caller, followed by
a service create and an invoke by the same caller. It reads JSON and changes
nothing.

  passrole_chain.py cloudtrail.json

Each event: {"ts","eventName","userIdentity","requestParameters":{"roleArn",...},
             "caller_privilege":int,"passed_role_privilege":int}
privilege is a simple rank you supply (0 low .. 9 admin).
"""
import argparse, json, sys
from collections import defaultdict

CREATE = {"CreateFunction", "RunInstances", "CreateJob", "RegisterTaskDefinition"}

def look(events):
    by_caller = defaultdict(lambda: {"passed_bigger": None, "created": False, "invoked": False})
    hits = []
    for e in events:
        who = e.get("userIdentity", "?")
        s = by_caller[who]
        if e.get("eventName") == "PassRole" or "roleArn" in (e.get("requestParameters") or {}):
            if e.get("passed_role_privilege", 0) > e.get("caller_privilege", 0):
                s["passed_bigger"] = e.get("requestParameters", {}).get("roleArn", "?")
        if e.get("eventName") in CREATE:
            s["created"] = True
        if e.get("eventName") == "InvokeFunction":
            s["invoked"] = True
        if s["passed_bigger"] and s["created"] and s["invoked"]:
            hits.append({"caller": who, "role": s["passed_bigger"]})
            by_caller[who] = {"passed_bigger": None, "created": False, "invoked": False}
    return hits

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    hits = look(events)
    for h in hits:
        print(f"! {h['caller']} passed a more-privileged role {h['role']} into a service and invoked it")
    if not hits:
        print("No pass-the-bigger-role chain in the log.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
