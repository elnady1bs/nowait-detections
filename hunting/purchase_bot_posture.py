#!/usr/bin/env python3
"""Can a bot out-buy your customers? Scalping is not an exploit; the purchase flow
does what it is built to do, bought at machine speed from many accounts. This
reads a description of the purchase-flow setup and flags the gaps: bot defense and
limits only on the page instead of the API the bot calls directly, no server-side
per-customer purchase cap, mass signups not stopped, and no detection of
machine-speed buying or resale. The page-only controls sort first. It reads JSON
and changes nothing.

  purchase_bot_posture.py setup.json
  purchase_bot_posture.py setup.json --gate   exit 1 if a bot could harvest the sale

Input: {"controls_on_api": bool, "server_side_cap": bool,
        "mass_signup_stopped": bool, "velocity_detection": bool}
"""
import argparse, json, sys

PAGE = "only on the page"


def scan(c):
    flags = []
    if not c.get("controls_on_api", False):
        flags.append(f"bot defense and limits are {PAGE}, not the API the bot calls directly")
    if not c.get("server_side_cap", False):
        flags.append("no server-side per-customer purchase cap: one buyer can take everything")
    if not c.get("mass_signup_stopped", False):
        flags.append("mass signups are not stopped: a scalper can field an army of accounts")
    if not c.get("velocity_detection", False):
        flags.append("no detection of machine-speed buying or the resale pattern")
    flags.sort(key=lambda f: 0 if PAGE in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if PAGE in f else "!  ") + f)
    if not flags:
        print("   controls on the API, server-side per-customer cap, mass signup stopped, machine-speed buying detected")
    if a.gate and flags:
        print(f"\n{len(flags)} purchase-bot gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
