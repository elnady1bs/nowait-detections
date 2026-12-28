#!/usr/bin/env python3
"""The breach is a 200, not a 403. This reads access-log events that each carry
the caller's role and the role the endpoint required, and flags the gap: an
admin function reached by a caller whose role was below it. A self-targeted role
change (a caller promoting its own account) sorts first, because it has almost
no benign version. A 403 is the check working and is never flagged. It reads
JSON and changes nothing.

  role_gap_hunt.py events.json

Input: {"events": [
          {"path":"/admin/users/7/role","caller":"u42","caller_role":"user",
           "required_role":"admin","status":200,"target":"u42"},
          {"path":"/admin/export","caller":"u42","caller_role":"user",
           "required_role":"admin","status":200}
        ]}
"""
import argparse, json

RANK = {"user", "member", "viewer"}  # non-admin roles, for readability only


def look(events):
    hits = []
    for e in events:
        if e.get("status") == 403:
            continue  # the check working, never a finding
        if e.get("caller_role") != e.get("required_role") and e.get("required_role") == "admin":
            caller = e.get("caller", "?")
            self_promote = e.get("target") == caller and "role" in (e.get("path") or "")
            reason = (f"{caller} promoted its own account via {e.get('path')}" if self_promote
                      else f"{caller} (role {e.get('caller_role')}) called admin endpoint {e.get('path')}")
            hits.append({"reason": reason, "rank": 0 if self_promote else 1})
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
        print("   no admin endpoint reached by a caller below the required role")


if __name__ == "__main__":
    main()
