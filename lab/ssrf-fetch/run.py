#!/usr/bin/env python3
"""The link preview that read the cloud keys, offline. An attacker aims a
server-side fetch at the metadata address (using a redirect to slip a name-only
filter). What changes across setups is whether validation checks the final IP
(not just the typed string), whether the app's egress to internal addresses is
blocked, and whether the metadata service is IMDSv2-only. No real network: the
request reaches metadata or not, and yields a token or not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def steal(checks_final_ip, blocks_egress, imdsv2):
    # the attacker uses a redirect from an allowed name, so a name-only filter is already beaten.
    # 1. does validation look at the final IP it will connect to?
    if checks_final_ip:
        return {"reached": False, "token": False, "breached": False,
                "note": "the final-IP check refused the fetch: the redirect resolved to an internal address"}
    # 2. can the app even reach the metadata address?
    if blocks_egress:
        return {"reached": False, "token": False, "breached": False,
                "note": "egress policy dropped the request to the metadata address"}
    # 3. the fetch reached metadata. does it get a token?
    if imdsv2:
        return {"reached": True, "token": False, "breached": False,
                "note": "the fetch reached metadata, but IMDSv2 denied the token"}
    return {"reached": True, "token": True, "breached": True,
            "note": "the fetch read the cloud keys and the token read the storage"}


def main():
    out = ["The link preview that read the cloud keys", "=" * 42, "",
           "An attacker aims a server-side fetch at the metadata address.", ""]
    setups = [
        ("No final-IP check, open egress, old metadata", dict(checks_final_ip=False, blocks_egress=False, imdsv2=False)),
        ("Final-IP check on the fetch", dict(checks_final_ip=True, blocks_egress=False, imdsv2=False)),
        ("No final-IP check, but egress to internal blocked", dict(checks_final_ip=False, blocks_egress=True, imdsv2=False)),
        ("Reaches metadata, but IMDSv2 required", dict(checks_final_ip=False, blocks_egress=False, imdsv2=True)),
    ]
    for label, kw in setups:
        r = steal(**kw)
        out.append(label + ":")
        out.append(f"    reached metadata: {'yes' if r['reached'] else 'no'}, token: {'yes' if r['token'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'CLOUD KEYS STOLEN' if r['breached'] else 'nothing taken'}")
        out.append("")
    out += ["Reading it", "-" * 42,
            "Checking the final IP beats the redirect, so the fetch never reaches",
            "metadata. Blocking the app's egress drops the request even when",
            "validation slips. IMDSv2 denies the token even if the request lands.",
            "Any one layer prevents the full breach; the string filter alone does not."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
