#!/usr/bin/env python3
"""May a machine stop this identity by itself? Answers from a list that people agreed on before. It stops nothing. Your own automation asks it first.

  stop_or_call.py arn:aws:iam::123456789012:role/web-shop --list policy/may_a_machine_stop_it.example.json

The first line that fits wins, the longest pattern first. An identity that is on no list: call. A line whose date is over: call, and tell the owner. Exit code 0 means stop, 3 means call.
"""
import argparse, datetime, fnmatch, json, re, sys


def base(arn):
    m = re.match(r"(arn:aws[\w-]*):sts::(\d+):assumed-role/([^/]+)/", arn); return f"{m[1]}:iam::{m[2]}:role/{m[3]}" if m else arn


def answer(arn, rules, today):
    for r in sorted(rules, key=lambda r: -len(r["match"])):
        if fnmatch.fnmatchcase(base(arn), r["match"]):
            if r["until"] < today: return "call", f"the agreement of {r['owner']} ended on {r['until']}"
            return ("stop" if r["machine"] == "stop" else "call"), f"{r['why']} ({r['owner']})"
    return "call", "nobody has decided about this identity. That is the finding"


def check(rules): return [f"line {i}: {k} is missing" for i, r in enumerate(rules, 1) for k in ("match", "machine", "why", "owner", "until") if not r.get(k)] + [f"line {i}: machine must be stop or call" for i, r in enumerate(rules, 1) if r.get("machine") not in ("stop", "call")]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("arn"); a.add_argument("--list", required=True); a = a.parse_args(); R = json.load(open(a.list, encoding="utf-8")); bad = check(R)
    if bad: print("\n".join(bad)); sys.exit(2)
    x, why = answer(a.arn, R, datetime.date.today().isoformat()); print(f"{x.upper()}: {why}"); sys.exit(0 if x == "stop" else 3)


if __name__ == "__main__":
    main()
