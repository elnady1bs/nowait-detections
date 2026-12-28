#!/usr/bin/env python3
"""The Teams lure leaves no email trace; it leaves an approval with no sign-in and
a tool launched after a chat. This reads sign-in events (each marked whether MFA
was approved and whether the user started the sign-in), remote-access tool
launches (each marked whether it followed a chat), and chat messages (each marked
external and whether it posed as IT). It flags an MFA approval with no
user-started sign-in (the approve-on-request step, sorted first), a remote-tool
launch right after a chat, and an external sender posing as IT. It reads JSON and
changes nothing.

  mfa_abuse_hunt.py events.json

Input: {"signins": [{"mfa_approved": true, "user_initiated": false}],
        "tool_launches": [{"tool": "QuickAssist", "after_chat": true}],
        "messages": [{"external": true, "poses_as_it": true}]}
"""
import argparse, json

NOSIGNIN = "no sign-in the user started"


def look(data):
    hits = []
    for s in data.get("signins", []):
        if s.get("mfa_approved") and s.get("user_initiated") is False:
            hits.append({"reason": f"an MFA prompt approved with {NOSIGNIN}", "rank": 0})
    for t in data.get("tool_launches", []):
        if t.get("after_chat"):
            hits.append({"reason": f"a remote-access tool ({t.get('tool','?')}) launched right after a chat", "rank": 1})
    for m in data.get("messages", []):
        if m.get("external") and m.get("poses_as_it"):
            hits.append({"reason": "an external sender posing as IT messaged staff", "rank": 1})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data)
    for h in hits:
        print(f"!! {h['reason']}")
    if not hits:
        print("   every MFA approval matched a user-started sign-in, no remote tool followed a chat, no external IT impersonation")


if __name__ == "__main__":
    main()
