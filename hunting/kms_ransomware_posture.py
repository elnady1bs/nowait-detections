#!/usr/bin/env python3
"""Could one stolen identity ransom our S3 data? Cloud ransomware uses your own
key: an identity that can both read data and destroy its key locks you out, and
same-bucket versions are not a backup. This reads a description of identities,
the bucket, and backups, and flags the gaps: a data identity that can also
schedule key deletion or re-encrypt under another key, no immutable backup out
of the identity's reach, and versioning as the only recovery. A read-and-destroy
identity sorts first. It reads JSON and changes nothing.

  kms_ransomware_posture.py cloud.json
  kms_ransomware_posture.py cloud.json --gate   exit 1 if one identity could lock and there is no safe backup

Input: {"identities": [{"name","can_read_data": bool,"can_delete_key": bool,"can_reencrypt_foreign": bool}],
        "immutable_backup_separate_account": bool, "only_recovery_is_versioning": bool}
"""
import argparse, json, sys

LOCK = "can read the data and"


def scan(data):
    flags = []
    for i in data.get("identities", []):
        name = i.get("name", "?")
        if i.get("can_read_data") and (i.get("can_delete_key") or i.get("can_reencrypt_foreign")):
            how = "schedule its key for deletion" if i.get("can_delete_key") else "re-encrypt it under another key"
            flags.append(f"identity {name} {LOCK} {how}: it can ransom the data")
    if not data.get("immutable_backup_separate_account", False):
        flags.append("there is no immutable backup in a separate account: no recovery out of reach")
    if data.get("only_recovery_is_versioning", False):
        flags.append("the only recovery is same-bucket versioning, which an attacker deletes")
    flags.sort(key=lambda f: 0 if LOCK in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if LOCK in f else "!  ") + f)
    if not flags:
        print("   no identity can both read and destroy the key, and an immutable off-reach backup exists")
    if a.gate and flags:
        print(f"\n{len(flags)} ransomware gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
