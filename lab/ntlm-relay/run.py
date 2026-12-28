#!/usr/bin/env python3
"""One relay, and the domain was gone, offline. An attacker poisons a lookup or
coerces a sign-in, captures a privileged NTLM authentication, and relays it to the
directory to grant replication and run DCSync. The capture works when conditions
allow; what changes is whether the relay lands and reaches the domain. No real
directory: a 'relay' is a flag and 'hashes' is a count.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

TOTAL_HASHES = 5000  # the whole domain

def attack(llmnr_on, directory_signed, replication_on_dcs_only):
    # 1. capture: poisoning needs the broadcast; coercion still works without it
    captured = True  # coercion path is always available in this model
    # 2. relay to the directory
    if directory_signed:
        return {"relayed": False, "granted": False, "hashes": 0,
                "note": "relay refused: session not bound to the real client"}
    relayed = captured
    # 3. grant replication + DCSync
    if replication_on_dcs_only:
        return {"relayed": relayed, "granted": False, "hashes": 0,
                "note": "relay landed, but could not grant replication (DCs only)"}
    return {"relayed": relayed, "granted": True, "hashes": TOTAL_HASHES,
            "note": "granted replication and ran DCSync: whole domain dumped"}

def main():
    out = ["One relay, and the domain was gone", "=" * 40, "",
           "The attacker captures a privileged NTLM sign-in and relays it to the directory.", ""]
    setups = [
        ("LLMNR on, directory unsigned, replication spread", dict(llmnr_on=True, directory_signed=False, replication_on_dcs_only=False)),
        ("Directory signed (SMB signing + LDAP channel binding)", dict(llmnr_on=True, directory_signed=True, replication_on_dcs_only=False)),
        ("Replication rights on domain controllers only", dict(llmnr_on=True, directory_signed=False, replication_on_dcs_only=True)),
        ("Directory signed AND replication on DCs only", dict(llmnr_on=False, directory_signed=True, replication_on_dcs_only=True)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    relayed: {'yes' if r['relayed'] else 'no'}, hashes dumped: {r['hashes']}  <-- {r['note']}")
        out.append(f"    -> {'DOMAIN GONE' if r['hashes'] else 'held'}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "The sign-in was captured every time. Signing refused the relay at",
            "the directory, whoever was caught. Replication-on-DCs-only blocked",
            "the domain-wide dump but let the relay land. Sign the directory",
            "and kill the broadcast first; restrict replication to cap the prize."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
