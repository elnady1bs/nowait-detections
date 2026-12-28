#!/usr/bin/env python3
"""Which of our service accounts would fall to Kerberoasting, and which to look
at first. Reads an export of accounts that have a Service Principal Name and
sorts them by how easy the ticket is to crack. It reads a list. It requests no
ticket and attacks nothing.

  weak_service_accounts.py accounts.json
  weak_service_accounts.py accounts.json --gate       exit 1 if any is weak (for CI)

Each account in the JSON list may have:
  name, spn (one or a list), enctypes (msDS-SupportedEncryptionTypes, a number),
  pwd_age_days, managed ("gmsa"/"dmsa"/false), admin (true if privileged),
  pwd_len (if known).
A managed account (gMSA/dMSA) is treated as safe: its password is 120 random
characters and rotates on its own. Everything else is scored.
"""
import argparse, json, sys

# msDS-SupportedEncryptionTypes bits. AES is 0x8 (128) and 0x10 (256).
AES = 0x18
def has_aes(enc): return (int(enc) & AES) != 0 if enc not in (None, "") else False
def rc4_only(enc):
    # 0 means "not defined", and AD then falls back to RC4. 4 is RC4 only.
    if enc in (None, ""): return True
    return not has_aes(int(enc))

def score(acc):
    why, pts = [], 0
    if acc.get("managed") in ("gmsa", "dmsa"):
        return 0, ["managed account, password is long and rotates"]
    enc = acc.get("enctypes", "")
    if rc4_only(enc):
        pts += 3; why.append("ticket can be issued with RC4 (fast to crack)")
    age = acc.get("pwd_age_days")
    if isinstance(age, (int, float)) and age > 365:
        pts += 2; why.append(f"password is {int(age)} days old")
    L = acc.get("pwd_len")
    if isinstance(L, (int, float)) and L < 25:
        pts += 2; why.append(f"password is {int(L)} characters (floor is 25)")
    if acc.get("admin"):
        pts += 3; why.append("account is privileged, so a crack is a big win")
    if not why:
        why.append("AES only and long password, but still a hand-set account")
    return pts, why

def look(accounts):
    out = []
    for a in accounts:
        if not a.get("spn"): continue
        pts, why = score(a)
        out.append({"name": a.get("name", "?"), "score": pts, "managed": a.get("managed") or False,
                    "admin": bool(a.get("admin")), "why": why})
    out.sort(key=lambda r: -r["score"])
    return out

def load(path):
    return json.load(open(path, encoding="utf-8-sig"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("accounts")
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = look(load(a.accounts))
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            flag = "!" if r["score"] >= 5 else " "
            print(f"{flag} {r['name']:<28} score {r['score']}: {'; '.join(r['why'])}")
    if a.gate and any(r["score"] >= 5 for r in rows):
        sys.exit(1)

if __name__ == "__main__":
    main()
