#!/usr/bin/env python3
"""Counts events in windows of ten minutes. One event cannot answer "how many different things did this key ask?", so the rules of case 9 and case 11 read these rows.

  python3 catch/windows.py calls cloudtrail.jsonl     one row for each access key and window
  python3 catch/windows.py pushes okta.jsonl          one row for each user and window

A line is one event, as the log writes it. The window starts at the first event, not at a round minute."""
import json, sys
from collections import defaultdict
from datetime import datetime
when = lambda s: datetime.fromisoformat(s[:19]).timestamp()


def groups(events, who, at, seconds=600):
    """Events of one owner, cut when ten minutes are over."""
    by = defaultdict(list)
    for e in events:
        if who(e): by[who(e)].append(e)
    for w, l in by.items():
        l.sort(key=at); part = []
        for e in l:
            if part and when(at(e)) - when(at(part[0])) >= seconds: yield w, part; part = []
            part.append(e)
        if part: yield w, part


def calls(events):
    for w, l in groups(events, lambda e: (e.get("userIdentity") or {}).get("accessKeyId"), lambda e: e["eventTime"]):
        n = lambda f: len({e[f] for e in l})
        yield w, l, {"start": l[0]["eventTime"], "calls": len(l), "different_calls": n("eventName"), "services": n("eventSource"), "regions": n("awsRegion"), "refused": sum(bool(e.get("errorCode")) for e in l)}


def pushes(events):
    """Okta. A push that failed, and what came after the last of them. The factor decides, because Okta writes a password with the same event type."""
    l0 = [e for e in events if e["eventType"] == "user.authentication.auth_via_mfa"]
    for w, l in groups(l0, lambda e: e["actor"]["alternateId"], lambda e: e["published"]):
        push = lambda e: e["debugContext"]["debugData"].get("factor") == "OKTA_VERIFY_PUSH"; ok = lambda e: e["outcome"]["result"] == "SUCCESS"
        bad = [i for i, e in enumerate(l) if push(e) and not ok(e)]; first = bad[0] if bad else len(l); last = bad[-1] if bad else len(l)
        yield w, l, {"start": l[0]["published"], "failed_pushes": len(bad), "success_after_first_failure": sum(ok(e) for e in l[first:]), "push_approved_after_last_failure": sum(ok(e) and push(e) for e in l[last:]), "reason": sorted({e["outcome"]["reason"] for e in l if e["outcome"].get("reason")})}


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("calls", "pushes"): sys.exit(__doc__)
    for w, _, row in {"calls": calls, "pushes": pushes}[sys.argv[1]](json.loads(x) for x in open(sys.argv[2]) if x.strip()): print(json.dumps({"who": w, **row}))
