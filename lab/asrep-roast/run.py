#!/usr/bin/env python3
"""The account that skipped the first question, offline. Two accounts: one requires
pre-authentication, one does not. We model the domain controller's reply and an
offline crack. No real Kerberos or crypto: 'crackable' means a weak password; a
managed password is modelled as uncrackable.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

ACCOUNTS = {
    "svc-legacy":  {"preauth": False, "password": "Summer2024"},     # weak, skips pre-auth
    "svc-managed": {"preauth": False, "password": "<40-char-random-gMSA>"},  # skips, but managed
    "svc-normal":  {"preauth": True,  "password": "Summer2024"},     # weak, but requires pre-auth
}
WEAK = {"Summer2024", "Password1", "Welcome1"}

def dc_reply(acct):
    """What the domain controller returns to an unauthenticated AS-REQ."""
    a = ACCOUNTS[acct]
    if a["preauth"]:
        return None  # pre-auth required: no blob without proof of the password
    return {"encrypted_with": a["password"]}  # the roastable blob

def crack(blob):
    return blob["encrypted_with"] if blob and blob["encrypted_with"] in WEAK else None

def main():
    out = ["The account that skipped the first question", "=" * 44, ""]
    for name in ACCOUNTS:
        blob = dc_reply(name)
        if blob is None:
            out.append(f"{name:14}: pre-auth required -> DC returns nothing to crack")
            continue
        cracked = crack(blob)
        verdict = f"CRACKED: {cracked}" if cracked else "blob returned, but password uncrackable"
        mark = "  <-- password recovered" if cracked else ""
        out.append(f"{name:14}: pre-auth skipped -> {verdict}{mark}")
    out += ["", "Reading it", "-" * 44,
            "svc-legacy skipped the first question and had a weak password,",
            "so the domain handed out a blob and it cracked. svc-managed also",
            "skipped it, but its managed password made the blob useless.",
            "svc-normal had the same weak password, but pre-authentication",
            "meant the domain handed out nothing. The fix is to require",
            "pre-authentication; the backstop is an uncrackable password."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
