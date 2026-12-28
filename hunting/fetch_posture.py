#!/usr/bin/env python3
"""Can a pasted link aim your server at the cloud keys? A feature that fetches a
user-supplied URL makes a request from inside your network; where it may go
decides whether a link reaches the metadata address. This reads a description of
a URL-fetch feature and flags the gaps: no allow-list on the destination (a link
can aim it anywhere), the app able to reach the metadata and internal ranges,
validation of the typed string instead of the final IP (a redirect or rebind
slips it), and no IMDSv2. The no-allow-list gap sorts first. It reads JSON and
changes nothing.

  fetch_posture.py feature.json
  fetch_posture.py feature.json --gate   exit 1 if a link could reach the metadata address

Input: {"target_allowlisted": bool, "blocks_internal_egress": bool,
        "checks_final_ip": bool, "imdsv2_required": bool}
"""
import argparse, json, sys

ANY = "aim it anywhere"


def scan(c):
    flags = []
    if not c.get("target_allowlisted", False):
        flags.append(f"the fetcher accepts any destination, not an allow-list: a link can {ANY}")
    if not c.get("blocks_internal_egress", False):
        flags.append("the app can reach the metadata address and internal ranges: a fetch has a path there")
    if not c.get("checks_final_ip", False):
        flags.append("validation checks the typed URL, not the final IP: a redirect or rebind slips it")
    if not c.get("imdsv2_required", False):
        flags.append("the metadata service is not IMDSv2-only: a reached metadata yields a token")
    flags.sort(key=lambda f: 0 if ANY in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if ANY in f else "!  ") + f)
    if not flags:
        print("   destination allow-listed, internal egress blocked, final IP checked, IMDSv2 required")
    if a.gate and flags:
        print(f"\n{len(flags)} fetch gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
