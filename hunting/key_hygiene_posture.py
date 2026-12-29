#!/usr/bin/env python3
"""Will a downloaded service-account key sink you when it leaks? A downloadable
long-lived key is a file that travels and never expires. This reads a description
of the key setup and flags the gaps: long-lived downloadable keys allowed at all,
no secret scanning of repos and history, service accounts scoped broadly, and no
alert on a key used from a new place. The allowed downloadable keys sort first. It
reads JSON and changes nothing.

  key_hygiene_posture.py setup.json
  key_hygiene_posture.py setup.json --gate   exit 1 if a leaked key could read the lake

Input: {"downloadable_keys_allowed": bool, "secret_scanning": bool,
        "least_privilege": bool, "alert_on_new_source": bool}
"""
import argparse, json, sys

KEYS = "downloadable keys are allowed"


def scan(c):
    flags = []
    if c.get("downloadable_keys_allowed", False):
        flags.append(f"long-lived {KEYS}: a key can be downloaded, committed, and copied")
    if not c.get("secret_scanning", False):
        flags.append("no secret scanning of repos and git history: a committed key is not found")
    if not c.get("least_privilege", False):
        flags.append("service accounts are scoped broadly: a leaked key reads the whole lake")
    if not c.get("alert_on_new_source", False):
        flags.append("no alert on a key used from a new place or reading in bulk")
    flags.sort(key=lambda f: 0 if KEYS in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if KEYS in f else "!  ") + f)
    if not flags:
        print("   no downloadable keys, repos and history scanned, accounts scoped small, new-source use alerted")
    if a.gate and flags:
        print(f"\n{len(flags)} key-hygiene gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
