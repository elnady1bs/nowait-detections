#!/usr/bin/env python3
"""The files were locked with their own cloud key, offline. An attacker with a
compromised identity tries to ransom S3 data. What changes across setups is
whether the identity can destroy the key, whether an immutable off-reach backup
exists, and (once a key deletion is scheduled) whether it is cancelled in time.
No real cloud: an object is 'readable' or 'locked', recovery is a flag.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

OBJECTS = 100000  # objects in the bucket


def attack(identity_can_destroy_key, immutable_backup, cancelled_in_time):
    # 1. the attacker re-encrypts / schedules the key for deletion
    if not identity_can_destroy_key:
        return {"locked": 0, "recovered": OBJECTS, "note": "identity cannot destroy the key: data stays readable"}
    locked = OBJECTS
    # 2. recovery: an immutable off-reach backup, or cancelling the key deletion in time
    if immutable_backup:
        return {"locked": locked, "recovered": OBJECTS, "note": "locked, but restored from the immutable separate-account copy"}
    if cancelled_in_time:
        return {"locked": locked, "recovered": OBJECTS, "note": "locked, but the scheduled key deletion was cancelled in time"}
    return {"locked": locked, "recovered": 0, "note": "locked, no backup, key deletion not cancelled: data lost"}


def main():
    out = ["The files were locked with their own cloud key", "=" * 46, "",
           "A compromised identity tries to ransom the bucket's data.", ""]
    setups = [
        ("Identity can destroy the key, no backup, not cancelled", dict(identity_can_destroy_key=True, immutable_backup=False, cancelled_in_time=False)),
        ("Identity cannot destroy the key (duties split)", dict(identity_can_destroy_key=False, immutable_backup=False, cancelled_in_time=False)),
        ("Identity can destroy the key, but an immutable backup exists", dict(identity_can_destroy_key=True, immutable_backup=True, cancelled_in_time=False)),
        ("Identity can destroy the key, no backup, but cancelled in time", dict(identity_can_destroy_key=True, immutable_backup=False, cancelled_in_time=True)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    objects locked: {r['locked']:,}, recovered: {r['recovered']:,}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'DATA LOST' if r['recovered']==0 else 'recovered'}")
        out.append("")
    out += ["Reading it", "-" * 46,
            "Splitting the key so the data identity cannot destroy it stops the",
            "lock entirely. An immutable off-reach backup recovers even a full",
            "lock. And because a scheduled key deletion is reversible for days,",
            "cancelling it in time recovers too. Split the key, keep a copy out",
            "of reach, and watch for the deletion you can still cancel."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
