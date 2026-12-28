#!/usr/bin/env python3
"""Which of our chatbot's tools could an injected instruction turn against us? An
LLM tool (function, plugin, skill) is dangerous in proportion to what it can do.
This reads a bot's tool definitions and flags excessive agency: tools that can
change, delete or send; tools that reach data with a generic high-privileged
identity instead of the asking user's; open-ended tools (run a query, fetch a URL,
send anywhere); and high-impact tools with no human-approval gate. It reads JSON
and changes nothing.

  bot_tool_inventory.py tools.json
  bot_tool_inventory.py tools.json --gate   exit 1 on a write/send tool that is
                                            generic-identity and ungated

Input: {"tools": [{"name", "actions": ["read"|"change"|"delete"|"send"],
                   "identity": "user"|"generic", "open_ended": bool,
                   "approval": bool}]}
"""
import argparse, json, sys

HIGH_IMPACT = {"change", "delete", "send"}

def grade(tool):
    actions = {str(a).lower() for a in tool.get("actions", [])}
    identity = str(tool.get("identity", "user")).lower()
    open_ended = bool(tool.get("open_ended", False))
    approval = bool(tool.get("approval", False))
    high = actions & HIGH_IMPACT
    flags = []
    if high:
        flags.append(f"can {', '.join(sorted(high))}")
    if identity == "generic":
        flags.append("reaches data as a generic high-privileged identity")
    if open_ended:
        flags.append("open-ended (free-form query, URL or command)")
    if high and not approval:
        flags.append("high-impact with no human approval")
    # the dangerous shape: can write/send, on a generic identity, ungated
    dangerous = bool(high) and identity == "generic" and not approval
    dangerous = dangerous or (open_ended and identity == "generic")
    return {"name": tool.get("name", "?"), "flags": flags, "dangerous": dangerous}

def scan(tools):
    return [grade(t) for t in tools]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    tools = data.get("tools", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(tools):
        if r["flags"]:
            print(("!! " if r["dangerous"] else "!  ") + f"{r['name']}: " + "; ".join(r["flags"]))
            if r["dangerous"]:
                bad += 1
        else:
            print(f"   {r['name']}: read-only, scoped to the user")
    if a.gate and bad:
        print(f"\n{bad} tool(s) can change or send on a generic identity with no approval.")
        sys.exit(1)

if __name__ == "__main__":
    main()
