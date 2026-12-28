#!/usr/bin/env python3
"""Can a web page command our AI browser agent? An agent that reads the open web
and acts in the user's sessions trusts two things it should not: that page
content is not an instruction, and that every action was wanted. This reads a
description of the agent setup and flags the gaps: content not separated from
instructions in code (a page can command the agent), no consent gate on
sensitive actions, the user's full ambient sessions instead of a scoped
identity, no content sanitization, and no per-action instruction log. The
missing structural separation sorts first. It reads JSON and changes nothing.

  agent_action_posture.py agent.json
  agent_action_posture.py agent.json --gate   exit 1 if a page could act as the user

Input: {"content_separated_from_instructions": bool, "consent_gate_on_sensitive": bool,
        "sessions_scoped": bool, "content_sanitized": bool, "logs_instruction_per_action": bool}
"""
import argparse, json, sys

NOSEP = "command the agent"


def scan(a):
    flags = []
    if not a.get("content_separated_from_instructions", False):
        flags.append(f"page content can enter the instruction path: a page can {NOSEP}")
    if not a.get("consent_gate_on_sensitive", False):
        flags.append("sensitive actions need no user consent: a hijacked agent acts silently")
    if not a.get("sessions_scoped", False):
        flags.append("the agent holds the user's full sessions: its reach is the user's whole access")
    if not a.get("content_sanitized", False):
        flags.append("fetched content is not sanitized: hidden instructions reach the model")
    if not a.get("logs_instruction_per_action", False):
        flags.append("actions are not logged with the instruction behind them: the hijack is invisible")
    flags.sort(key=lambda f: 0 if NOSEP in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    cfg = json.load(open(a.file, encoding="utf-8"))
    flags = scan(cfg)
    for f in flags:
        print(("!! " if NOSEP in f else "!  ") + f)
    if not flags:
        print("   instruction separated from content in code, consent on sensitive actions, scoped sessions, content sanitized, actions logged")
    if a.gate and flags:
        print(f"\n{len(flags)} agent gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
