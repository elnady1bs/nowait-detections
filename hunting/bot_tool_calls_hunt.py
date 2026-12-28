#!/usr/bin/env python3
"""Did an injected instruction drive the bot's tools? The chat looks like normal
support, so we watch the tool calls, not the words. This reads a tool-call log and
flags two tells: one conversation whose calls touch many different customers, and
a high-impact action (change, delete, send) with no human approval attached. It
reads JSON and changes nothing.

  bot_tool_calls_hunt.py calls.json
  bot_tool_calls_hunt.py calls.json --cross 3   flag a conversation touching >=3 customers

Input: a list of calls, each {"conversation","tool","action","customer","approved"}.
"""
import argparse, json, sys

HIGH_IMPACT = {"change", "delete", "send"}
CROSS = 3  # one conversation touching this many distinct customers = reaching across users

def look(calls, cross=CROSS):
    by_conv = {}
    for c in calls:
        by_conv.setdefault(str(c.get("conversation", "?")), []).append(c)
    hits = []
    for conv, cs in by_conv.items():
        customers = {str(c.get("customer")) for c in cs if c.get("customer") is not None}
        ungated = [c for c in cs if str(c.get("action", "")).lower() in HIGH_IMPACT and not c.get("approved", False)]
        reasons = []
        if len(customers) >= cross:
            reasons.append(f"touched {len(customers)} different customers")
        if ungated:
            acts = sorted({str(c.get("action", "")).lower() for c in ungated})
            reasons.append(f"{len(ungated)} {'/'.join(acts)} action(s) with no approval")
        if reasons:
            hits.append({"conversation": conv, "reasons": reasons,
                         "customers": len(customers), "ungated": len(ungated)})
    hits.sort(key=lambda h: (-h["ungated"], -h["customers"]))
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--cross", type=int, default=CROSS)
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    calls = data.get("calls", data) if isinstance(data, dict) else data
    hits = look(calls, a.cross)
    for h in hits:
        print(f"! conversation {h['conversation']}: " + "; ".join(h["reasons"]))
    if not hits:
        print("  no cross-customer reach or ungated high-impact action in this log")
    sys.exit(1 if any(h["ungated"] for h in hits) else 0)

if __name__ == "__main__":
    main()
