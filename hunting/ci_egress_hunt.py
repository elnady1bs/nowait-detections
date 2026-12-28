#!/usr/bin/env python3
"""Did a CI job exfiltrate? A pwn request hides inside a normal build, so we watch
the job: an outbound call to a destination not on the build allow-list, and a step
that prints something secret-shaped into the log. This reads a CI job log and
flags both. It reads JSON and changes nothing.

  ci_egress_hunt.py joblog.json --allow registry.npmjs.org,github.com

Input: a list of events, each {"job","action":"egress"|"print","destination",
       "secret_shaped": bool}.
"""
import argparse, json, sys

def look(events, allow=None):
    allow = {str(d).lower() for d in (allow or [])}
    hits = []
    for e in events:
        job = str(e.get("job", "?"))
        action = str(e.get("action", "")).lower()
        if action == "egress":
            dest = str(e.get("destination", "")).lower()
            if dest and dest not in allow:
                hits.append({"job": job, "reason": f"outbound call to {dest} (not on the build allow-list)"})
        if action == "print" and bool(e.get("secret_shaped", False)):
            hits.append({"job": job, "reason": "printed a secret-shaped value into the log"})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--allow", default="")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    allow = [x for x in a.allow.split(",") if x]
    hits = look(events, allow)
    for h in hits:
        print(f"! {h['job']}: {h['reason']}")
    if not hits:
        print("  no unexpected egress or secret printing in this job")
    sys.exit(1 if hits else 0)

if __name__ == "__main__":
    main()
