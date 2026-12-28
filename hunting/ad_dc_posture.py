#!/usr/bin/env python3
"""Could a stolen privileged account stand up a rogue domain controller and push
a silent change? Domain controllers trust each other's replication, so a machine
that becomes a DC is trusted as a peer. This reads a description of the AD setup
and flags the gaps: DC-registration rights held broadly instead of a tiny tiered
set, replication accepted from any peer instead of only known DCs, no
reconciliation of directory state against the change log, and tier-0 accounts not
isolated. The broadly-held rights sort first. It reads JSON and changes nothing.

  ad_dc_posture.py setup.json
  ad_dc_posture.py setup.json --gate   exit 1 if a rogue DC could push an unseen change

Input: {"dc_registration_tiered": bool, "replication_known_peers_only": bool,
        "state_log_reconciliation": bool, "tier0_protected": bool}
"""
import argparse, json, sys

BROAD = "broadly held"


def scan(c):
    flags = []
    if not c.get("dc_registration_tiered", False):
        flags.append(f"DC-registration rights are {BROAD}: many accounts can stand up a domain controller")
    if not c.get("replication_known_peers_only", False):
        flags.append("replication is accepted from any peer, not only known domain controllers")
    if not c.get("state_log_reconciliation", False):
        flags.append("directory state is not reconciled against the change log: an out-of-tool change is invisible")
    if not c.get("tier0_protected", False):
        flags.append("tier-0 accounts are not isolated (PAW, MFA): the starting privilege is easy to steal")
    flags.sort(key=lambda f: 0 if BROAD in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if BROAD in f else "!  ") + f)
    if not flags:
        print("   DC-registration tiered, replication from known DCs only, state reconciled against the log, tier-0 isolated")
    if a.gate and flags:
        print(f"\n{len(flags)} AD-DC gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
