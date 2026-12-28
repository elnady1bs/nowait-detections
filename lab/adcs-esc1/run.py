#!/usr/bin/env python3
"""The certificate that made anyone an admin, offline. A low-privileged user
tries to enrol a logon certificate naming the domain admin, then use it. What
changes across setups is whether the template lets the requester name the
subject, whether enrolment needs approval, and whether, having a forged cert,
resetting the admin password evicts it (it does not; only revocation does). No
real CA: an enrolment returns issued or refused.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def enrol_and_use(requester_names_subject, approval_required, response):
    # 1. can the user get a certificate naming the admin?
    if not requester_names_subject:
        return {"issued": False, "admin": False, "note": "template builds the subject from the account: cannot name the admin"}
    if approval_required:
        return {"issued": False, "admin": False, "note": "enrolment held for approval: not issued on demand"}
    # 2. the certificate is issued and used to log on as the admin
    issued = True
    # 3. does the chosen response evict it?
    if response == "reset_password":
        evicted = False
    elif response == "revoke_certificate":
        evicted = True
    else:
        evicted = False
    return {"issued": issued, "admin": not evicted,
            "note": ("response revoked the certificate: access ended" if evicted
                     else "response did not revoke it: still logging on as admin")}


def main():
    out = ["The certificate that made anyone an admin", "=" * 42, "",
           "A user enrols a logon certificate naming the domain admin, then uses it.", ""]
    setups = [
        ("Requester names the subject, no approval; responder resets the password", dict(requester_names_subject=True, approval_required=False, response="reset_password")),
        ("Requester names the subject, no approval; responder revokes the certificate", dict(requester_names_subject=True, approval_required=False, response="revoke_certificate")),
        ("Subject built from the account (template fixed)", dict(requester_names_subject=False, approval_required=False, response="reset_password")),
        ("Requester names the subject, but enrolment needs approval", dict(requester_names_subject=True, approval_required=True, response="reset_password")),
    ]
    for label, kw in setups:
        r = enrol_and_use(**kw)
        out.append(label + ":")
        out.append(f"    certificate issued: {'yes' if r['issued'] else 'no'}, still admin: {'yes' if r['admin'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append("")
    out += ["Reading it", "-" * 42,
            "Building the subject from the account, or requiring approval, stops",
            "the certificate being issued at all. Once a forged certificate",
            "exists, resetting the admin password does nothing; only revoking",
            "the certificate evicts it. Fix the template, and revoke, do not reset."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
