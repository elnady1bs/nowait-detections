#!/usr/bin/env python3
"""How much of the vault could one stolen VM token read? A VM identity that can
read the whole vault turns any foothold on that box into every secret. This reads
a description of a VM identity's setup and flags the gaps: a wildcard grant over
the vault instead of named secrets, a metadata service that is not IMDSv2-only
(an SSRF can mint the token), long-lived secrets, and no alert on a workload
reading outside its normal set. The wildcard grant sorts first: it is the blast
radius. It reads JSON and changes nothing.

  vault_identity_posture.py identity.json
  vault_identity_posture.py identity.json --gate   exit 1 if one token could drain the vault

Input: {"wildcard_vault_grant": bool, "imdsv2_required": bool,
        "secrets_short_lived": bool, "per_identity_read_alert": bool}
"""
import argparse, json, sys

WILD = "whole vault"


def scan(c):
    flags = []
    if c.get("wildcard_vault_grant", False):
        flags.append(f"the identity can read the {WILD}, not just its named secrets: a stolen token reads everything")
    if not c.get("imdsv2_required", False):
        flags.append("the metadata service is not IMDSv2-only: a request that reaches the box can mint the token")
    if not c.get("secrets_short_lived", False):
        flags.append("vault secrets are long-lived: a stolen one stays valid")
    if not c.get("per_identity_read_alert", False):
        flags.append("no alert when a workload reads outside its normal secrets: a raid is invisible")
    flags.sort(key=lambda f: 0 if WILD in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if WILD in f else "!  ") + f)
    if not flags:
        print("   identity scoped to named secrets, IMDSv2 required, secrets short-lived, reads alerted per identity")
    if a.gate and flags:
        print(f"\n{len(flags)} vault-identity gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
