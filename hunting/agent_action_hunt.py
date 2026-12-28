#!/usr/bin/env python3
"""A hijacked agent action looks exactly like the user working, so detect the
link, not the action. This reads the agent's actions, each with the user
instruction behind it (or none), and the destinations its actions sent data to.
It flags a sensitive action with no matching user instruction (the hijack, which
sorts first) and an action that sent data to a destination taken from page
content rather than from the user. It reads JSON and changes nothing.

  agent_action_hunt.py actions.json

Input: {"actions": [{"action":"send","sensitive":true,"instruction":null}],
        "egress": [{"to":"evil.example","source":"page"}]}
"""
import argparse, json

HIJACK = "no user instruction"


def look(data):
    hits = []
    for act in data.get("actions", []):
        if act.get("sensitive", False) and not act.get("instruction"):
            hits.append({"reason": f"sensitive action '{act.get('action','?')}' with {HIJACK} behind it", "rank": 0})
    for e in data.get("egress", []):
        if e.get("source") == "page":
            hits.append({"reason": f"an agent action sent data to {e.get('to','?')}, a destination from page content", "rank": 1})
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
        print("   every sensitive action traces to a user instruction and no action sent data to a page-chosen destination")


if __name__ == "__main__":
    main()
