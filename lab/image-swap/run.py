#!/usr/bin/env python3
"""The image was signed, the tag moved, offline. An attacker with push access
moves a deployed tag to a malicious image. What changes across setups is whether
the registry allows the tag to move, whether the deployment is pinned to an
immutable digest, and whether admission verifies the exact signed digest. No real
cluster: the swapped image runs or it does not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def deploy(immutable_tags, pin_digest, verify_signed_digest):
    # the attacker tries to move the deployed tag to a malicious image.
    # 1. does the registry allow the tag to move?
    if immutable_tags:
        return {"moved": False, "ran_swapped": False,
                "note": "the registry refused to repoint the immutable tag"}
    # 2. tag moved. does the deployment pull by pinned digest or by the tag?
    if pin_digest:
        return {"moved": True, "ran_swapped": False,
                "note": "digest-pinned deploy ignored the moved tag and ran the signed image"}
    # 3. deploy by tag. does admission verify the exact signed digest?
    if verify_signed_digest:
        return {"moved": True, "ran_swapped": False,
                "note": "admission refused the swapped digest: it was not the signed one"}
    return {"moved": True, "ran_swapped": True,
            "note": "the cluster pulled the moved tag and ran the attacker's image"}


def main():
    out = ["The image was signed, the tag moved", "=" * 35, "",
           "An attacker with push access moves a deployed tag to a bad image.", ""]
    setups = [
        ("Mutable tags, deploy by tag, signature-exists check", dict(immutable_tags=False, pin_digest=False, verify_signed_digest=False)),
        ("Registry tags immutable", dict(immutable_tags=True, pin_digest=False, verify_signed_digest=False)),
        ("Deploy pinned to the signed digest", dict(immutable_tags=False, pin_digest=True, verify_signed_digest=False)),
        ("Deploy by tag, but admission verifies the signed digest", dict(immutable_tags=False, pin_digest=False, verify_signed_digest=True)),
    ]
    for label, kw in setups:
        r = deploy(**kw)
        out.append(label + ":")
        out.append(f"    tag moved: {'yes' if r['moved'] else 'no'}, swapped image ran: {'yes' if r['ran_swapped'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'SWAPPED IMAGE RUNNING' if r['ran_swapped'] else 'ran the signed image, or nothing'}")
        out.append("")
    out += ["Reading it", "-" * 35,
            "Immutable tags stop the move at the registry. A digest-pinned deploy",
            "ignores the moved tag. Admission that verifies the exact signed digest",
            "refuses the swap. Any one layer runs the signed image; a tag deploy",
            "with only a signature-exists check runs the attacker's."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
