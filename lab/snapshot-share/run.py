#!/usr/bin/env python3
"""The bucket was private, the backup was not, offline. An attacker with a weak
foothold cannot read the locked bucket, so it reaches for a copy: it reads an
open backup bucket, and it shares a snapshot to an account it owns. What changes
across setups is whether the copy was locked, whether the share was allowed, and
whether a shared snapshot was readable without the key. No real cloud: a 'read'
and a 'share' are flags, and 'records' is a count.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

TOTAL_RECORDS = 1_800_000  # the customer records, in the bucket and in the snapshot


def attack(backup_public, share_allowed, backup_encrypted_own_key):
    got = 0
    notes = []
    # 1. read the backup bucket directly
    if backup_public:
        got += TOTAL_RECORDS // 2
        notes.append("read the open backup bucket")
    else:
        notes.append("backup bucket refused: account Block Public Access")
    # 2. share a snapshot to the attacker's own account
    if not share_allowed:
        notes.append("snapshot share denied: not an approved account")
    elif backup_encrypted_own_key:
        notes.append("snapshot shared, but unreadable without the key")
    else:
        got += TOTAL_RECORDS // 2
        notes.append("snapshot shared and restored in the attacker's account")
    return {"records": got, "note": "; ".join(notes)}


def main():
    out = ["The bucket was private. The backup was not.", "=" * 44, "",
           "A weak foothold cannot open the locked bucket, so it reaches for a copy.", ""]
    setups = [
        ("No controls on the copies", dict(backup_public=True, share_allowed=True, backup_encrypted_own_key=False)),
        ("Account-wide Block Public Access", dict(backup_public=False, share_allowed=True, backup_encrypted_own_key=False)),
        ("Block Public + share only to own accounts", dict(backup_public=False, share_allowed=False, backup_encrypted_own_key=False)),
        ("Block Public + own-key encryption (share lands, key does not)", dict(backup_public=False, share_allowed=True, backup_encrypted_own_key=True)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    records taken: {r['records']:,} of {TOTAL_RECORDS:,}  <-- {r['note']}")
        out.append(f"    -> {'DATA LEFT' if r['records'] else 'nothing taken'}")
        out.append("")
    out += ["Reading it", "-" * 44,
            "The locked bucket was never the way in; the copies were. Block Public",
            "Access closed the open backup. Share-to-own-accounts stopped the",
            "snapshot going to a stranger. Own-key encryption made a shared",
            "snapshot a brick. Lock every copy like the source, or the copy is",
            "the way out."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
