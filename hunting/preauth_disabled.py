#!/usr/bin/env python3
"""Which accounts skip the first question? An Active Directory account flagged
'do not require Kerberos pre-authentication' will hand out an offline-crackable
blob to anyone who asks. This reads an export of accounts and flags every one with
the flag set, privileged accounts first. It reads JSON and changes nothing.

  preauth_disabled.py accounts.json
  preauth_disabled.py accounts.json --gate      exit 1 if any account skips pre-auth

The flag is bit 0x400000 (4194304) in userAccountControl, or a plain
"preauth_required": false. Pre-authentication is the proof you know the password
before the domain hands you anything; an account without it is the door.
"""
import argparse, json, sys

DONT_REQ_PREAUTH = 0x400000  # 4194304

def disabled(a):
    if "preauth_required" in a:
        return not a["preauth_required"]
    uac = a.get("userAccountControl")
    return bool(uac is not None and int(uac) & DONT_REQ_PREAUTH)

def scan(accounts):
    out = [a for a in accounts if disabled(a)]
    out.sort(key=lambda a: (not a.get("privileged"), a.get("name", "")))
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    accounts = data.get("accounts", data) if isinstance(data, dict) else data
    hits = scan(accounts)
    for h in hits:
        mark = "!!" if h.get("privileged") else "! "
        print(f"{mark} {h.get('name','?')}: pre-authentication disabled"
              + ("  (privileged)" if h.get("privileged") else ""))
    if not hits:
        print("No account skips pre-authentication.")
    if a.gate and hits:
        print(f"\n{len(hits)} account(s) skip pre-authentication.")
        sys.exit(1)

if __name__ == "__main__":
    main()
