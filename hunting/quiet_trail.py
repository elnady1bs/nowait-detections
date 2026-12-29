#!/usr/bin/env python3
"""Did somebody make our cloud log quieter, and are there hours without any event? It reads CloudTrail events and changes nothing.

  quiet_trail.py events.jsonl [--log-bucket NAME] [--hours 6]      exit 1 if something was found

One event in each line, or the files of CloudTrail with "Records". --log-bucket: the bucket that keeps your logs; without it, each short lifetime for files is shown.
Silence is judged for each region. A region that you do not use is silent all the time, so give it only the regions with work in them."""
import argparse, collections, datetime, json, sys


def events(path):
    t = open(path, encoding="utf-8").read(); rows = [json.loads(t)] if t.lstrip().startswith('{"Records"') else [json.loads(l) for l in t.splitlines() if l.strip()]
    return [e for r in rows for e in (r.get("Records", [r]))]


def quieter(e, bucket=None):
    n, p = e["eventName"], e.get("requestParameters") or {}; b = p.get("bucketName"); ours = bucket in (None, b)
    if n == "StopLogging": return f"the trail {p.get('name')} was stopped"
    if n == "DeleteTrail": return f"the trail {p.get('name')} was deleted"
    if n == "UpdateTrail" and (p.get("isMultiRegionTrail") is False or p.get("includeGlobalServiceEvents") is False or p.get("enableLogFileValidation") is False): return f"the trail {p.get('name')} records less than before"
    if n == "PutEventSelectors":
        s = p.get("eventSelectors") or []
        if any(x.get("includeManagementEvents") is False or x.get("readWriteType") in ("ReadOnly", "WriteOnly") for x in s) or p.get("advancedEventSelectors"): return f"the trail {p.get('trailName')} has a new filter. Read it"
    if n in ("DeleteBucket", "PutBucketPolicy", "DeleteBucketPolicy") and bucket and ours: return f"{n} on the bucket that keeps the log"
    if n in ("PutBucketLifecycle", "PutBucketLifecycleConfiguration") and ours:
        d = p.get("expirationDays"); r = (p.get("LifecycleConfiguration") or {}).get("Rule") or []; r = [r] if isinstance(r, dict) else r
        d = min([d] * (d is not None) + [int(x["Expiration"]["Days"]) for x in r if isinstance(x.get("Expiration"), dict) and x["Expiration"].get("Days")] or [9999])
        if d < 90: return f"files in {b} live for {d} day{'s' * (d != 1)} from now on"


def silence(rows, hours):
    by = collections.defaultdict(list); out = []
    for e in rows: by[e.get("awsRegion")].append(datetime.datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00")))
    for r, t in by.items():
        t.sort(); out += [f"{r}: no event for {(b - a).total_seconds() / 3600:.0f} hours, from {a:%Y-%m-%d %H:%M} UTC" for a, b in zip(t, t[1:]) if (b - a).total_seconds() > hours * 3600]
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--log-bucket"); a.add_argument("--hours", type=float); a = a.parse_args(); rows = sorted(events(a.file), key=lambda e: e["eventTime"]); n = 0
    for e in rows:
        s = quieter(e, a.log_bucket)
        if s: n += 1; u = e.get("userIdentity", {}); print(f"!! {e['eventTime']} {e['awsRegion']}: {s}{', and it was refused' if e.get('errorCode') else ''}. By {u.get('userName') or u.get('type')}")
    for s in silence(rows, a.hours) if a.hours else []: n += 1; print("!! " + s)
    if not n: print(f"   nothing in {len(rows)} events made the log quieter")
    return 1 if n else 0


if __name__ == "__main__": sys.exit(main())
