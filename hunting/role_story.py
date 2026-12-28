#!/usr/bin/env python3
"""Another company borrowed one of our roles. What did it do? Reads CloudTrail files (JSON or .gz) and tells the story of each session. No network.

  role_story.py cloudtrail/ --known 203.0.113.0/24

--known: the addresses that the vendor says are its own. Without it, every outside address is a question.
Reads of single files are in CloudTrail only when S3 data events are switched on. If they are missing, the script says so.
"""
import argparse, gzip, ipaddress, json, pathlib, sys
from datetime import datetime

SECRET = {"GetSecretValue": "secret", "BatchGetSecretValue": "secret", "GetParameter": "parameter", "GetParameters": "parameter", "GetParametersByPath": "parameter", "GetFunctionConfiguration": "function", "GetFunction": "function"}
t = lambda e: datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00"))


def read(paths):
    out = []
    for p in paths:
        p = pathlib.Path(p)
        for f in sorted(x for x in p.rglob("*") if x.name.endswith((".json", ".json.gz"))) if p.is_dir() else [p]:
            d = json.load(gzip.open(f, "rt") if f.name.endswith(".gz") else open(f, encoding="utf-8-sig")); out += d.get("Records", []) if isinstance(d, dict) else d
    return sorted(out, key=lambda e: e["eventTime"])


def inside(ip, nets):
    try: return any(ipaddress.ip_address(ip) in n for n in nets)
    except ValueError: return ip.endswith(".amazonaws.com")  # an AWS service, not an address


def stories(ev, known=(), quiet=30):
    nets = [ipaddress.ip_network(k) for k in known]; before, out = {}, []
    data = any(e.get("eventName") == "GetObject" for e in ev)
    for e in ev:
        who, role = e.get("userIdentity") or {}, (e.get("requestParameters") or {}).get("roleArn")
        if e.get("eventName") != "AssumeRole" or not role or e.get("errorCode") or who.get("accountId") in (None, role.split(":")[4]): continue
        gap = (t(e) - before[role]).days if role in before else None; before[role] = t(e)
        key = ((e.get("responseElements") or {}).get("credentials") or {}).get("accessKeyId"); ses = (e.get("requestParameters") or {}).get("roleSessionName")
        mine = [x for x in ev if x["eventTime"] >= e["eventTime"] and ((key and (x.get("userIdentity") or {}).get("accessKeyId") == key) or (not key and (x.get("userIdentity") or {}).get("arn", "").endswith(f"/{role.split('/')[-1]}/{ses}")))]
        got = [x for x in mine if x["eventName"] in SECRET and not x.get("errorCode")]; files = [x for x in mine if x["eventName"] == "GetObject" and not x.get("errorCode")]
        s = {"role": role, "account": who["accountId"], "by": who.get("arn") or who.get("principalId"), "time": e["eventTime"], "ip": e.get("sourceIPAddress", "?"), "session": ses, "gap": gap, "strange": not inside(e.get("sourceIPAddress", "?"), nets), "secrets": len(got), "minutes": round((t(got[-1]) - t(got[0])).total_seconds() / 60, 1) if got else 0, "files": len(files), "buckets": sorted({(x.get("requestParameters") or {}).get("bucketName") for x in files}), "no": sum(bool(x.get("errorCode")) for x in mine), "names": sorted({(x.get("requestParameters") or {}).get("secretId") or (x.get("requestParameters") or {}).get("name") or (x.get("requestParameters") or {}).get("functionName") or "?" for x in got}), "data": data}
        s["sure"] = s["strange"] and (s["secrets"] >= 5 or (gap is None or gap >= quiet) and (s["secrets"] or s["files"])); out.append(s)
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("paths", nargs="+"); a.add_argument("--known", action="append", default=[]); a.add_argument("--quiet", type=int, default=30, help="days of silence that make a visit strange"); a = a.parse_args()
    ev = read(a.paths); rows = stories(ev, a.known, a.quiet)
    for s in rows:
        print(f"{'ACT NOW ' if s['sure'] else 'ASK     ' if s['strange'] else 'known   '} {s['time']}  account {s['account']} borrowed {s['role'].split('/')[-1]} from {s['ip']}")
        print("          " + ("first visit in these files" if s["gap"] is None else f"{s['gap']} days after the visit before") + f". session name: {s['session']}")
        if s["secrets"]: print(f"          read {s['secrets']} secrets, parameters and settings in {s['minutes']} minutes")
        if s["files"]: print(f"          read {s['files']} files in {', '.join(map(str, s['buckets']))}")
        if s["no"]: print(f"          was refused {s['no']} times")
        if s["sure"]: print("          Do it in this order: 1. close the role, also for sessions that are open; 2. change what it read: " + ", ".join(s["names"][:6]) + (" and more" if len(s["names"]) > 6 else "") + "; 3. look for new keys; 4. call the vendor.")
    if not rows: print("No other account borrowed a role in these files.")
    elif not rows[0]["data"]: print("\nThere is no read of a single file in these logs. That can mean: nobody read one. More often it means: S3 data events are off.")
    sys.exit(1 if any(s["sure"] for s in rows) else 0)


if __name__ == "__main__":
    main()
