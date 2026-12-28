#!/usr/bin/env python3
"""Did a planted memory fire? A poisoned entry shows when a recalled memory drives
a sensitive action that nothing in the current session asked for. This reads an
agent action log and flags a sensitive read or outbound send that was driven by a
recalled memory with no cause in the session. It reads JSON and changes nothing.

  memory_recall_hunt.py actions.json

Input: a list of actions, each {"action","sensitive": bool,
       "driven_by_memory": bool, "memory_id", "session_cause": bool}.
"""
import argparse, json, sys

def look(actions):
    hits = []
    for a in actions:
        if (bool(a.get("driven_by_memory", False)) and bool(a.get("sensitive", False))
                and not bool(a.get("session_cause", False))):
            hits.append({"action": str(a.get("action", "?")),
                         "memory_id": str(a.get("memory_id", "?")),
                         "reason": "driven by a recalled memory with no cause in the session"})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    actions = data.get("actions", data) if isinstance(data, dict) else data
    hits = look(actions)
    for h in hits:
        print(f"! {h['action']} (memory {h['memory_id']}): {h['reason']}")
    if not hits:
        print("  no memory-driven sensitive action without a session cause")
    sys.exit(1 if hits else 0)

if __name__ == "__main__":
    main()
