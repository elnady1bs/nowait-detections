#!/usr/bin/env python3
"""One account asked for many service tickets in a short time. That is the one
place Kerberoasting is loud: the domain controller writes Event ID 4769 for every
service ticket it hands out. Reads those events and finds the account that asked
for far more different services than anyone else, and the ones that asked with
RC4. It reads logs. It requests no ticket and attacks nothing.

  roast_bursts.py security-4769.json
  roast_bursts.py security-4769.json --window 10 --min 15

Input is one JSON object per line, or a JSON list, each event with at least:
  TicketEncryptionType (e.g. "0x17"), ServiceName, TargetUserName or Account,
  IpAddress or Client Address, and a time (UtcTime / TimeCreated / t).
A machine or service asking for its own tickets is normal; a person's account
asking for twenty different service accounts in five minutes is not.
"""
import argparse, json, re, sys
from datetime import datetime

RC4 = {"0x17", "0x18", "23", "24"}          # RC4-HMAC and the export variant
TIME_KEYS = ("UtcTime", "TimeCreated", "t", "time")

def _field(e, *names, default=""):
    for n in names:
        if n in e and e[n] not in (None, ""): return e[n]
    return default

def _secs(e):
    for k in TIME_KEYS:
        v = e.get(k)
        if v is None: continue
        if isinstance(v, (int, float)): return float(v)
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
            try: return datetime.strptime(str(v)[:26].replace("Z", ""), fmt).timestamp()
            except ValueError: pass
    return 0.0

def _machine(name):
    # A computer or managed service account ends in $. Those ask for their own
    # tickets all day; they are not what we are looking for.
    return str(name).rstrip("@").endswith("$")

def load(path):
    t = open(path, encoding="utf-8-sig").read().strip()
    if t.startswith("["): return json.loads(t)
    return [json.loads(l) for l in t.splitlines() if l.strip()]

def look(events, window_min=10, min_services=15):
    by = {}
    for e in events:
        if str(_field(e, "EventID", "Event ID", default="4769")) not in ("4769", ""):
            continue
        who = _field(e, "TargetUserName", "Account", "AccountName", "who")
        svc = _field(e, "ServiceName", "service")
        if not who or not svc or _machine(who): continue
        enc = str(_field(e, "TicketEncryptionType", "enc", "encryption")).lower()
        ip = _field(e, "IpAddress", "Client Address", "ClientAddress", "ip")
        by.setdefault(who, []).append((_secs(e), svc, enc in RC4, ip))
    out = []
    win = window_min * 60
    for who, rows in by.items():
        rows.sort()
        # biggest set of distinct services inside any sliding window
        best, best_rc4, best_ip, best_svcs = 0, 0, set(), set()
        i = 0
        for j in range(len(rows)):
            while rows[j][0] - rows[i][0] > win: i += 1
            svcs = {r[1] for r in rows[i:j + 1]}
            if len(svcs) > best:
                chunk = rows[i:j + 1]
                best = len(svcs)
                best_rc4 = len({r[1] for r in chunk if r[2]})
                best_ip = {r[3] for r in chunk if r[3]}
                best_svcs = svcs
        if best >= min_services:
            out.append({"who": who, "services": best, "rc4_services": best_rc4,
                        "window_min": window_min, "from": sorted(best_ip)[:5],
                        "examples": sorted(best_svcs)[:8]})
    out.sort(key=lambda r: (-r["rc4_services"], -r["services"]))
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--window", type=int, default=10, help="minutes")
    ap.add_argument("--min", type=int, default=15, help="distinct services")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    hits = look(load(a.log), a.window, a.min)
    if a.json:
        print(json.dumps(hits, indent=2)); return
    if not hits:
        print("No account asked for that many services in the window."); return
    for h in hits:
        tag = f"{h['rc4_services']} of them with RC4" if h["rc4_services"] else "none with RC4"
        print(f"{h['who']}: {h['services']} services in {h['window_min']} min, {tag}")
        print(f"    from {', '.join(h['from']) or '?'}  e.g. {', '.join(h['examples'][:4])}")

if __name__ == "__main__":
    main()
