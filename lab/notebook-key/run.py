#!/usr/bin/env python3
"""The key file in the notebook, offline. A workload needs a bucket. What changes
across setups is whether it uses short-lived identity (so no downloadable key
exists), whether secret scanning catches a committed key before use, and whether
the account is scoped small (so a used key reads one bucket, not the lake). No
real cloud: the key exists or not, is used or caught, and reads a bucket or the
lake.

Run:  python3 run.py     (writes results-2026-12-29.txt)
"""
import os


def run(short_lived_identity, secret_scanning, least_privilege):
    # 1. is there a downloadable key to leak at all?
    if short_lived_identity:
        return {"key_exists": False, "used": False, "read": "none", "harvested": False,
                "note": "no downloadable key existed: the workload used short-lived identity"}
    # 2. a key exists and leaks. does scanning find it before use?
    if secret_scanning:
        return {"key_exists": True, "used": False, "read": "none", "harvested": False,
                "note": "the scanner found the committed key and it was disabled before use"}
    # 3. the key is used. how much does the account let it read?
    if least_privilege:
        return {"key_exists": True, "used": True, "read": "one bucket", "harvested": False,
                "note": "the leaked key worked, but the account reached only its one bucket"}
    return {"key_exists": True, "used": True, "read": "the whole lake", "harvested": True,
            "note": "the leaked key read the whole data lake the broad account could see"}


def main():
    out = ["The key file in the notebook", "=" * 28, "",
           "A workload needs a bucket; a downloadable key may leak.", ""]
    setups = [
        ("Downloadable key, no scanning, broad account", dict(short_lived_identity=False, secret_scanning=False, least_privilege=False)),
        ("Short-lived workload identity", dict(short_lived_identity=True, secret_scanning=False, least_privilege=False)),
        ("Downloadable key, but secret scanning on", dict(short_lived_identity=False, secret_scanning=True, least_privilege=False)),
        ("Leaked key used, but the account is scoped small", dict(short_lived_identity=False, secret_scanning=False, least_privilege=True)),
    ]
    for label, kw in setups:
        r = run(**kw)
        out.append(label + ":")
        out.append(f"    key exists: {'yes' if r['key_exists'] else 'no'}, used: {'yes' if r['used'] else 'no'}, read: {r['read']}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'DATA LAKE STOLEN' if r['harvested'] else 'bounded or blocked'}")
        out.append("")
    out += ["Reading it", "-" * 28,
            "Short-lived identity means there is no key to leak. Secret scanning",
            "catches a committed key before it is used. Least privilege bounds a",
            "used key to one bucket. Only a downloadable key on a broad account,",
            "unscanned, reads the whole lake."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-29.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
