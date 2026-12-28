#!/usr/bin/env python3
"""The bucket was private. Was the copy? This reads a description of a cloud
estate and flags the three ways a backup leaks what the original protects: a
backup bucket with no Block Public Access, a snapshot shared to an account you
do not own, and a backup key whose policy grants an outside account. Active
exposure (a snapshot already shared out, a key already granting a stranger)
sorts first; the latent gap (a backup bucket that merely could be made public)
sorts after. It reads JSON and changes nothing.

  backup_posture.py estate.json
  backup_posture.py estate.json --gate   exit 1 if any copy is exposed

Input: {"own_accounts": ["1111","2222"],
        "buckets":   [{"name","is_backup": bool,"block_public": bool}],
        "snapshots": [{"name","shared_to": ["acct", ...]}],
        "keys":      [{"name","is_backup": bool,"grants": ["acct", ...]}]}
"""
import argparse, json, sys

ACTIVE = "shared to account"  # marks the active-exposure flags, sorted first
KEYOUT = "grants outside account"


def scan(estate):
    own = set(estate.get("own_accounts", []))
    flags = []
    for s in estate.get("snapshots", []):
        for acct in s.get("shared_to", []):
            if acct not in own:
                flags.append(f"snapshot {s.get('name','?')} is {ACTIVE} {acct}, which is not yours")
    for k in estate.get("keys", []):
        if not k.get("is_backup", False):
            continue
        for acct in k.get("grants", []):
            if acct not in own:
                flags.append(f"backup key {k.get('name','?')} {KEYOUT} {acct}")
    for b in estate.get("buckets", []):
        if b.get("is_backup", False) and not b.get("block_public", False):
            flags.append(f"backup bucket {b.get('name','?')} has no Block Public Access")
    # active exposure (a share out, a key granting a stranger) before the latent gap
    flags.sort(key=lambda f: 0 if (ACTIVE in f or KEYOUT in f) else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    estate = json.load(open(a.file, encoding="utf-8"))
    flags = scan(estate)
    for f in flags:
        print(("!! " if (ACTIVE in f or KEYOUT in f) else "!  ") + f)
    if not flags:
        print("   every copy is as private as its source: no public backup, no stray share")
    if a.gate and flags:
        print(f"\n{len(flags)} exposed cop(y/ies).")
        sys.exit(1)


if __name__ == "__main__":
    main()
