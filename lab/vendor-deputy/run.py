#!/usr/bin/env python3
"""The vendor role without a secret word, offline. An attacker tries to reach your
account through the shared vendor (the confused deputy) or by assuming the role
directly. What changes across setups is whether the role requires an ExternalId
and whether the trust policy pins the vendor's exact principal. No real cloud: the
assume succeeds or it does not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def assume(require_external_id, pin_principal, from_vendor, presents_external_id):
    # 1. principal pin: only the vendor's exact identity may try at all
    if pin_principal and not from_vendor:
        return {"assumed": False, "note": "the principal pin denied an assume from a non-vendor account"}
    # 2. ExternalId: the request must present your secret word
    if require_external_id and not presents_external_id:
        return {"assumed": False, "note": "the ExternalId condition refused a request that could not present your word"}
    # 3. nothing proved whose behalf this is (or it is genuinely yours)
    return {"assumed": True, "note": "the role was assumed"}


def main():
    out = ["The vendor role without a secret word", "=" * 37, "",
           "An attacker tries to reach your account through the shared vendor.", ""]
    setups = [
        ("Confused deputy, no ExternalId, no principal pin", dict(require_external_id=False, pin_principal=False, from_vendor=True, presents_external_id=False), True),
        ("ExternalId required (vendor can't present yours for the attacker)", dict(require_external_id=True, pin_principal=False, from_vendor=True, presents_external_id=False), True),
        ("Direct assume from the attacker's account, principal pinned", dict(require_external_id=False, pin_principal=True, from_vendor=False, presents_external_id=False), True),
        ("The real vendor acting for you, with your ExternalId", dict(require_external_id=True, pin_principal=True, from_vendor=True, presents_external_id=True), False),
    ]
    for label, kw, attacker in setups:
        r = assume(**kw)
        who = "attacker" if attacker else "you"
        breach = attacker and r["assumed"]
        out.append(label + ":")
        out.append(f"    assumed ({who}): {'yes' if r['assumed'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'ATTACKER IN YOUR ACCOUNT' if breach else ('legitimate access' if r['assumed'] else 'blocked')}")
        out.append("")
    out += ["Reading it", "-" * 37,
            "Requiring an ExternalId stops the confused deputy: the vendor cannot",
            "present your secret word for someone else's request. Pinning the",
            "principal stops a direct assume from another account. The real vendor,",
            "with your ExternalId, still gets in; only the attacker is blocked."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
