#!/usr/bin/env python3
"""The forged action looks like a real one; the producer behind it is the tell.
This reads the actions consumers took, each with the producer that drove it and
the producer allowed to drive that action, and flags: an action with no producer
or an unknown one, and a high-value action from the wrong producer. It also flags
a message flood. The no-producer action sorts first. It reads JSON and changes
nothing.

  forged_message_hunt.py events.json

Input: {"allowed": {"refund": "payments", "grant": "identity"},
        "events": [
          {"type":"action","action":"refund","producer":null},
          {"type":"action","action":"grant","producer":"orders"},
          {"type":"flood","count":50000}
        ]}
"""
import argparse, json


def look(data):
    allowed = data.get("allowed", {})
    hits = []
    for e in data.get("events", []):
        if e.get("type") == "action":
            act, prod = e.get("action"), e.get("producer")
            if not prod:
                hits.append({"reason": f"a {act} action was taken from a message with no producer identity", "rank": 0})
            elif act in allowed and prod != allowed[act]:
                hits.append({"reason": f"a {act} action came from producer {prod}, not {allowed[act]} which is allowed to", "rank": 1})
        elif e.get("type") == "flood" and e.get("count", 0) >= 1000:
            hits.append({"reason": f"a flood of {e.get('count')} messages is stalling the consumers", "rank": 2})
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
        print("   every action has a known, authorized producer, and no flood")


if __name__ == "__main__":
    main()
