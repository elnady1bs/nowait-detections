#!/usr/bin/env python3
"""A trap account with a service name nobody uses. No real client ever asks for
its ticket, so a single Event ID 4769 for it is somebody looking for service
accounts to roast. It reads events. It sets no trap and attacks nothing: you
create the account yourself (see the README), then feed the logs here.

  honeypot_spn.py security-4769.json --spn MSSQLSvc/sql-reports.corp.local:1433
  honeypot_spn.py security-4769.json --spn-file honeypots.txt

Zero false positives is the point: the only reason to touch this service name is
to enumerate or roast it.
"""
import argparse, json, sys

def load(path):
    t = open(path, encoding="utf-8-sig").read().strip()
    if t.startswith("["): return json.loads(t)
    return [json.loads(l) for l in t.splitlines() if l.strip()]

def _norm(s): return str(s).split("@")[0].strip().lower()

def look(events, honeypots):
    traps = {_norm(h) for h in honeypots}
    out = []
    for e in events:
        if str(e.get("EventID", e.get("Event ID", "4769"))) not in ("4769", ""):
            continue
        svc = _norm(e.get("ServiceName", e.get("service", "")))
        if svc and svc in traps:
            out.append({"honeypot": svc,
                        "who": e.get("TargetUserName", e.get("Account", "?")),
                        "from": e.get("IpAddress", e.get("ip", "?")),
                        "enc": e.get("TicketEncryptionType", e.get("enc", "?")),
                        "when": e.get("UtcTime", e.get("t", "?"))})
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--spn", action="append", default=[])
    ap.add_argument("--spn-file")
    a = ap.parse_args()
    hp = list(a.spn)
    if a.spn_file:
        hp += [l.strip() for l in open(a.spn_file) if l.strip()]
    if not hp: sys.exit("Give at least one honeypot SPN with --spn or --spn-file.")
    hits = look(load(a.log), hp)
    for h in hits:
        print(f"ALERT honeypot {h['honeypot']} asked by {h['who']} from {h['from']} ({h['enc']}) at {h['when']}")
    if not hits:
        print("No request for any honeypot service. Good.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
