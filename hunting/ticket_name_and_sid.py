#!/usr/bin/env python3
"""Three questions about old Kerberos tickets. It reads files and changes nothing.

  ticket_name_and_sid.py events.jsonl --names names.json     a logon where the name and the SID belong to two different accounts
  ticket_name_and_sid.py events.jsonl --known accounts.txt   a ticket for a name that does not exist in the domain
  ticket_name_and_sid.py --krbtgt krbtgt.json                how old is the key that signs every ticket?

events.jsonl: 4624, 4672 and 4769 from the domain controllers, one JSON object in each line.
names.json: {"S-1-5-21-…-500": "Administrator"}, so that a SID can be compared with a name. If your log shows “DOMAIN\\\\Administrator” as the SID, you do not need it.
krbtgt.json: Get-ADUser krbtgt -Properties PasswordLastSet, 'msDS-KeyVersionNumber' | ConvertTo-Json"""
import argparse, datetime, json, re, sys


def short(n): return re.split(r"[\\/]", n or "")[-1].split("@")[0].lower()


def look(events, names=None, known=None):
    out, names = {}, names or {}
    for e in events:
        i = e.get("EventID")
        if i in (4624, 4672):
            n, s = (e.get("TargetUserName"), e.get("TargetUserSid")) if i == 4624 else (e.get("SubjectUserName"), e.get("SubjectUserSid")); real = names.get(s, s or "")
            if not n or n == "-" or real.startswith("S-1-") or short(real) in ("system", "null sid", "anonymous logon", "local service", "network service", ""): continue
            if short(n) != short(real): k = f"the name is “{n}”, the SID belongs to “{real}”"
            else: continue
        elif i == 4769 and known is not None and short(e.get("TargetUserName")) not in known: k = f"a ticket for “{e['TargetUserName']}”, and this account does not exist"
        else: continue
        out[k] = out.get(k, 0) + 1
    return [f"{k}, {n} times" for k, n in out.items()]


def age(k, today):
    v = k["PasswordLastSet"]; v = v.get("DateTime", v.get("value")) if isinstance(v, dict) else v; m = re.search(r"Date\((\d+)", str(v))
    d = datetime.datetime.fromtimestamp(int(m[1]) / 1000, datetime.timezone.utc).date() if m else datetime.date.fromisoformat(str(v)[:10])
    return d, (today - d).days


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("events", nargs="?"); a.add_argument("--names"); a.add_argument("--known"); a.add_argument("--krbtgt"); a.add_argument("--days", type=int, default=180); a = a.parse_args(); bad = 0
    if a.krbtgt: d, n = age(json.load(open(a.krbtgt, encoding="utf-8-sig")), datetime.date.today()); bad += n > a.days; print(f"{'!!' if n > a.days else '  '} the key of krbtgt is from {d}, {n} days old")
    if a.events:
        f = look([json.loads(l) for l in open(a.events, encoding="utf-8") if l.strip()], json.load(open(a.names)) if a.names else None, {short(x.strip()) for x in open(a.known) if x.strip()} if a.known else None); bad += len(f)
        for x in f: print("!! " + x)
        if not f: print("   every name fits its SID")
    return 1 if bad else 0


if __name__ == "__main__": sys.exit(main())
