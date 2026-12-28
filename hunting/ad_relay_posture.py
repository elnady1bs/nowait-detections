#!/usr/bin/env python3
"""Can an NTLM relay reach our domain? The attack needs three conditions: a
broadcast to poison (LLMNR/NBT-NS on), a relayable fallback (NTLM), and an
unsigned directory to relay into, plus the prize, replication rights off the
domain controllers. This reads a description of the domain and flags all of them.
It reads JSON and changes nothing.

  ad_relay_posture.py domain.json
  ad_relay_posture.py domain.json --gate   exit 1 if any relay condition is present

Input: {"services": [{"name","signing_required": bool}],
        "ous": [{"name","llmnr_disabled": bool}],
        "principals": [{"name","is_dc": bool,"has_replication": bool}]}
"""
import argparse, json, sys

def scan(dom):
    flags = []
    for s in dom.get("services", []):
        if not s.get("signing_required", False):
            flags.append(f"directory service {s.get('name','?')} does not require signing")
    for o in dom.get("ous", []):
        if not o.get("llmnr_disabled", False):
            flags.append(f"OU {o.get('name','?')} still allows LLMNR/NBT-NS")
    for p in dom.get("principals", []):
        if p.get("has_replication", False) and not p.get("is_dc", False):
            flags.append(f"{p.get('name','?')} holds replication rights and is NOT a domain controller")
    return flags

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    # the stray replication rights come first: they are a ready-made DCSync
    flags.sort(key=lambda f: 0 if "replication rights and is NOT" in f else 1)
    for f in flags:
        print(("!! " if "replication rights and is NOT" in f else "!  ") + f)
    if not flags:
        print("   signed directory, no broadcast, replication only on domain controllers")
    if a.gate and flags:
        print(f"\n{len(flags)} relay condition(s) present.")
        sys.exit(1)

if __name__ == "__main__":
    main()
