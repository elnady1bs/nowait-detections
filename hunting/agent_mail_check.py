#!/usr/bin/env python3
"""Was every task that one agent gave to another really sent by that agent, only once, and allowed? It reads the log of the messages and changes nothing.

  agent_mail_check.py messages.jsonl rules.json      exit 1 if something was found

A message: {"id": "…", "from": "planner", "to": "finance", "task": "pay", "signed_by": "planner" or null, "asked_by": "a person or null", "approved_by": null}
The rules: {"may": {"finance": {"pay": ["planner"], "report": ["planner", "research"]}}, "needs_person": ["pay"]}
signed_by is the name that your message bus proved, and not the name that the message gives itself."""
import json, sys


def check(messages, rules):
    seen, out = set(), []
    for n, m in enumerate(messages, 1):
        who, say = m.get("signed_by"), []
        if not who: say.append(f"nobody proved who sent it, it only says “{m.get('from')}”")
        elif who != m.get("from"): say.append(f"it says “{m.get('from')}”, and “{who}” sent it")
        if m.get("id") in seen: say.append("the same message a second time")
        seen.add(m.get("id")); may = rules.get("may", {}).get(m.get("to"), {}).get(m.get("task"))
        if may is None: say.append(f"no rule knows the task “{m.get('task')}” for “{m.get('to')}”")
        elif (who or m.get("from")) not in may: say.append(f"“{who or m.get('from')}” may not ask “{m.get('to')}” for “{m.get('task')}”")
        if m.get("task") in rules.get("needs_person", []) and not m.get("approved_by"): say.append("no person said yes")
        if say: out.append((n, say))
    return out


def main(a):
    if len(a) != 2: print(__doc__); return 2
    f = check([json.loads(l) for l in open(a[0], encoding="utf-8") if l.strip()], json.load(open(a[1], encoding="utf-8")))
    for n, s in f: print(f"!! message {n}: {'; '.join(s)}")
    if not f: print("   every task was sent by the agent it names, once, and with permission")
    return 1 if f else 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
