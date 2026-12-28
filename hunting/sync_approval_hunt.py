#!/usr/bin/env python3
"""The attacker's hand is the controller's trusted service account, so detect
what was deployed and whether it was approved, not who acted. This reads the
controller's sync events, each with the commit it applied and whether that
commit has a matching approval, and flags: a sync with no matching approval (the
review bypass), a sync that deployed a privileged workload or cluster-role
grant, and the controller's token used off the controller. An unapproved
privileged deploy sorts first. It reads JSON and changes nothing.

  sync_approval_hunt.py events.json

Input: {"events": [
          {"type":"sync","commit":"abc","approved":false,"privileged":true},
          {"type":"token_use","actor":"gitops-sa","from":"pod"}
        ]}
"""
import argparse, json


def look(events):
    hits = []
    for e in events:
        if e.get("type") == "sync":
            approved = e.get("approved", True)
            priv = e.get("privileged", False)
            if not approved and priv:
                hits.append({"reason": f"sync of {e.get('commit','?')} deployed a privileged resource with no matching approval", "rank": 0})
            elif not approved:
                hits.append({"reason": f"sync of {e.get('commit','?')} has no matching approval", "rank": 1})
            elif priv:
                hits.append({"reason": f"sync of {e.get('commit','?')} deployed a privileged resource", "rank": 1})
        elif e.get("type") == "token_use":
            if e.get("from") not in (None, "controller"):
                hits.append({"reason": f"the controller token ({e.get('actor','?')}) was used from {e.get('from')}, not the controller", "rank": 2})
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
        print("   every sync is approved and non-privileged, and the controller token stays on the controller")


if __name__ == "__main__":
    main()
