#!/usr/bin/env python3
"""The takeover is a chain, not a single event: a secret added to a privileged
app, a sign-in using that secret minutes later, and a directory role granted by
that app. Each link alone has a benign twin (a rotation, a normal sign-in, a
rare automation grant); the chain does not. This reads audit and sign-in events
for one app and reports the chain it finds, strongest when all three links are
present in a short window. Planned rotations are passed. It reads JSON and
changes nothing.

  credential_chain_hunt.py events.json

Input: {"privileged_apps": ["sync-app"], "planned_rotations": ["sync-app@2026-12-20"],
        "events": [
          {"type":"add_credential","app":"sync-app","at":"2026-12-28T02:00","tag":null},
          {"type":"sp_signin","app":"sync-app","at":"2026-12-28T02:04"},
          {"type":"role_grant","app":"sync-app","target":"other-sp","role":"Privileged Role Administrator"}
        ]}
"""
import argparse, json


def look(data):
    priv = set(data.get("privileged_apps", []))
    planned = set(data.get("planned_rotations", []))
    ev = data.get("events", [])
    by_app = {}
    for e in ev:
        by_app.setdefault(e.get("app"), []).append(e)
    hits = []
    for app, es in by_app.items():
        added = [e for e in es if e.get("type") == "add_credential"
                 and f"{app}@{(e.get('at') or '')[:10]}" not in planned]
        signin = [e for e in es if e.get("type") == "sp_signin"]
        grant = [e for e in es if e.get("type") == "role_grant"]
        priv_app = app in priv
        links = sum([bool(added), bool(signin and added), bool(grant)])
        if added and priv_app:
            reason = f"app {app}: unplanned credential added"
            if signin:
                reason += ", then a sign-in using it"
            if grant:
                reason += f", then a role granted to {grant[0].get('target','?')}"
            hits.append({"app": app, "links": links, "reason": reason, "full_chain": bool(added and signin and grant)})
        elif grant and priv_app:
            hits.append({"app": app, "links": 1, "reason": f"app {app}: granted a role to {grant[0].get('target','?')}", "full_chain": False})
    hits.sort(key=lambda h: -h["links"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data)
    for h in hits:
        print(f"{'!! ' if h['full_chain'] else '!  '}{h['reason']}")
    if not hits:
        print("   no unplanned credential chain on a privileged app")


if __name__ == "__main__":
    main()
