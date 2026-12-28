#!/usr/bin/env python3
"""Can a stranger pose as IT in your chat tool and talk a user into letting them
in? Email defenses do not see a Teams lure. This reads a description of the Teams,
MFA, and endpoint setup and flags the gaps: Teams open to messages from outside
tenants, MFA that can be approved by a prompt (no number matching or FIDO2),
unapproved remote-access tools not blocked, and no training or alerting on
chat-based IT impersonation. The open external messaging sorts first. It reads
JSON and changes nothing.

  teams_phish_posture.py setup.json
  teams_phish_posture.py setup.json --gate   exit 1 if a chat lure could let an attacker in

Input: {"external_messaging_restricted": bool, "phishing_resistant_mfa": bool,
        "remote_tools_blocked": bool, "trained_and_alerting": bool}
"""
import argparse, json, sys

OPEN = "open to outside messages"


def scan(c):
    flags = []
    if not c.get("external_messaging_restricted", False):
        flags.append(f"Teams is {OPEN}: a stranger can message staff posing as IT")
    if not c.get("phishing_resistant_mfa", False):
        flags.append("MFA can be approved by a prompt: a user can be talked into pressing it")
    if not c.get("remote_tools_blocked", False):
        flags.append("unapproved remote-access tools are not blocked: a user can hand over the machine")
    if not c.get("trained_and_alerting", False):
        flags.append("staff are not trained on chat IT-impersonation and it is not alerted")
    flags.sort(key=lambda f: 0 if OPEN in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if OPEN in f else "!  ") + f)
    if not flags:
        print("   external messaging restricted, phishing-resistant MFA, remote tools blocked, staff trained and alerted")
    if a.gate and flags:
        print(f"\n{len(flags)} chat-phishing gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
