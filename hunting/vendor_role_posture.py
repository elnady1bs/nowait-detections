#!/usr/bin/env python3
"""Will your vendor role act for anyone who names it? A cross-account role a SaaS
vendor can assume is a confused deputy unless it requires a shared secret word
(ExternalId) proving the request is yours. This reads a description of a vendor
role and flags the gaps: no ExternalId condition, a broad or wildcard principal
instead of the vendor's exact identity, broad permissions instead of least
privilege, and no alert on an odd assume. The missing ExternalId sorts first. It
reads JSON and changes nothing.

  vendor_role_posture.py role.json
  vendor_role_posture.py role.json --gate   exit 1 if the role is a confused deputy

Input: {"external_id_required": bool, "principal_pinned": bool,
        "least_privilege": bool, "alert_on_odd_assume": bool}
"""
import argparse, json, sys

NOID = "no ExternalId"


def scan(c):
    flags = []
    if not c.get("external_id_required", False):
        flags.append(f"the role requires {NOID}: the vendor will act for anyone who names it")
    if not c.get("principal_pinned", False):
        flags.append("the trust policy uses a broad principal, not the vendor's exact identity")
    if not c.get("least_privilege", False):
        flags.append("the role grants broad permissions: a misuse reads the account, not one resource")
    if not c.get("alert_on_odd_assume", False):
        flags.append("no alert on an assume without the ExternalId or a cross-account data copy")
    flags.sort(key=lambda f: 0 if NOID in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if NOID in f else "!  ") + f)
    if not flags:
        print("   ExternalId required, principal pinned, least privilege, odd assumes alerted")
    if a.gate and flags:
        print(f"\n{len(flags)} vendor-role gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
