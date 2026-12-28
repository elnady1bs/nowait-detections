#!/usr/bin/env python3
"""Who works in our cloud faster than a person, and does something new each time? Reads CloudTrail files (JSON or .gz) and tells the story of each identity. No network.

  pace_story.py today/ --normal last-month/

A person is slow. A normal program is fast and does the same few things each day. Something that is fast AND asks for many different things AND is refused and tries another way deserves a call.
--normal: older files. What an identity did there is not new. Without it, each program looks new, and the script says so. Fast does not prove that it is an AI. It proves that you have no time.
"""
import argparse, gzip, json, pathlib, statistics, sys
from datetime import datetime

t = lambda e: datetime.fromisoformat(e["eventTime"].replace("Z", "+00:00")).timestamp()


def read(paths):
    out = []
    for p in map(pathlib.Path, paths):
        for f in sorted(x for x in p.rglob("*") if x.name.endswith((".json", ".json.gz"))) if p.is_dir() else [p]:
            d = json.load(gzip.open(f, "rt") if f.name.endswith(".gz") else open(f, encoding="utf-8-sig")); out += d.get("Records", []) if isinstance(d, dict) else d
    return sorted(out, key=lambda e: e["eventTime"])


def who(e):
    u = e.get("userIdentity") or {}
    if u.get("type") == "AWSService" or u.get("invokedBy"): return None  # AWS itself works on your behalf
    return ((u.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn") or u.get("arn") or u.get("accessKeyId")


def what(e): return f"{e.get('eventSource', '?').split('.')[0]}:{e.get('eventName', '?')}"


def stories(ev, old=(), window=120, many=15):
    known, by = {}, {}
    for e in old: known.setdefault(who(e), set()).add(what(e))
    for e in ev:
        if who(e): by.setdefault(who(e), []).append(e)
    out = []
    for n, E in by.items():
        best = (0, None); j = 0; T = [t(e) for e in E]; new = [what(e) not in known.get(n, ()) for e in E]
        for i in range(len(E)):
            while T[i] - T[j] > window: j += 1
            k = len({what(E[x]) for x in range(j, i + 1) if new[x]}); best = max(best, (k, j), key=lambda x: x[0])
        no = sum(bool(e.get("errorCode")) for e in E); turns = sum(bool(a.get("errorCode")) and what(a) != what(b) and t(b) - t(a) <= 60 for a, b in zip(E, E[1:]))
        gaps = [b - a for a, b in zip(T, T[1:])]; made = sorted({what(e) for e in E if e["eventName"] in ("CreateAccessKey", "CreateUser", "CreateRole", "CreateLoginProfile", "PutUserPolicy", "AttachUserPolicy", "AttachRolePolicy", "UpdateFunctionCode20150331v2", "UpdateAssumeRolePolicy", "CreateSchedule") and not e.get("errorCode")})
        out.append({"who": n, "first": E[0]["eventTime"], "actions": len(E), "minutes": (T[-1] - T[0]) / 60, "new": best[0], "burst": E[best[1]]["eventTime"] if best[1] is not None else None, "refused": no, "turns": turns, "gap": statistics.median(gaps) if gaps else None, "made": made, "ips": sorted({e.get("sourceIPAddress", "?") for e in E}), "known": n in known, "sure": best[0] >= many and (turns >= 2 or bool(made))})
    return sorted(out, key=lambda s: (-s["sure"], -s["new"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("paths", nargs="+"); a.add_argument("--normal", action="append", default=[]); a.add_argument("--many", type=int, default=15, help="different new actions in two minutes"); a = a.parse_args()
    R = stories(read(a.paths), read(a.normal), many=a.many); shown = 0
    for s in R:
        if not s["sure"] and s["new"] < a.many: continue
        shown += 1; print(f"{'ACT NOW' if s['sure'] else 'ASK    '} {s['who']}, from {', '.join(s['ips'][:3])}")
        print(f"        {s['new']} different new actions in two minutes, from {s['burst']}. {s['actions']} actions in {s['minutes']:.1f} minutes")
        print(f"        refused {s['refused']} times, and {s['turns']} times it tried something else within a minute" + ("" if s["known"] or not a.normal else ". It was never in the older files"))
        if s["made"]: print(f"        made or changed: {', '.join(s['made'])}")
        if s["sure"]: print("        In this order: 1. stop this identity and its open sessions; 2. stop each identity that it made, borrowed or found; 3. look for timers and functions that it left; 4. then read.")
    if not shown: print("Nobody was fast and new at the same time.")
    if not a.normal: print("You gave no older files, so everything counts as new. Deployment tools will be on this list.")
    sys.exit(1 if any(s["sure"] for s in R) else 0)


if __name__ == "__main__":
    main()
