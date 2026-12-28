#!/usr/bin/env python3
"""How fast are we, from the first bad action to the stop? And how far would the attackers from the public reports be by then? Python only.

  time_budget.py --log 5 --rule 5 --wait 12 --decide 10 --act 3      minutes: log arrives, rule runs, somebody opens the alarm, somebody may decide, the stop works
  time_budget.py --csv alarms.csv                                   the same from your own cases, columns: first_action,alarm,opened,stopped (ISO time)

The cases come from public reports and are only examples. They were chosen because their times are known, so they are not an average.
"""
import argparse, csv, statistics, sys
from datetime import datetime

CASES = [(0.17, "tested the stolen cloud keys (a decoy of AWS, 2026)"), (5, "from GitHub secrets to the key vault (Microsoft, November 2026)"), (8, "from the first key to running code with administrator rights (Sysdig, November 2025)"), (12.7, "94 actions, a timer to come back, five tries to take data out (a decoy of AWS, 2026)"),
         (15, "from the first account to deep access, the fastest case (Google, October 2026)"), (180, "from the first look to administrator rights, less than three hours (Microsoft, November 2026)"), (240, "from the first account to deep access, the usual case (Google, October 2026)")]
STEPS = (("log", "the log arrives"), ("rule", "the rule runs"), ("wait", "somebody opens the alarm"), ("decide", "somebody may decide"), ("act", "the stop works"))


def passed(m): return [c for c in CASES if c[0] <= m]


def from_csv(path):
    p = lambda x: datetime.fromisoformat(x.strip().replace("Z", "+00:00")); R = [{k: p(v) for k, v in r.items() if k in ("first_action", "alarm", "opened", "stopped") and v} for r in csv.DictReader(open(path, encoding="utf-8-sig"))]
    full = [r for r in R if len(r) == 4]; m = lambda a, b: statistics.median((r[b] - r[a]).total_seconds() / 60 for r in full) if full else None
    return len(R), len(full), {"until the alarm": m("first_action", "alarm"), "until somebody opens it": m("alarm", "opened"), "until the stop": m("opened", "stopped"), "all": m("first_action", "stopped")}


def show(total):
    print(f"\nFrom the first action to the stop: {total:.0f} minutes. By then, in the public cases, the attacker had")
    for m, x in passed(total): print(f"  {m:>6.1f} min  {x}")
    if not passed(total): print("  nothing yet from this list")
    left = [c for c in CASES if c[0] > total]
    if left: print(f"You would be in time for: {left[0][1]}")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--csv")
    for k, x in STEPS: a.add_argument(f"--{k}", type=float, default=0, help=f"minutes until {x}")
    a = a.parse_args()
    if a.csv:
        n, k, r = from_csv(a.csv)
        if not k: sys.exit("No line has all four times. Which one is missing is your first finding.")
        print(f"{n} cases, {k} with all four times. Median, in minutes:")
        for x, m in r.items(): print(f"  {x:<26}{m:>7.1f}")
        return show(r["all"])
    V = [(x, getattr(a, k)) for k, x in STEPS]; total = sum(m for _, m in V)
    if not total: sys.exit("Give me your minutes, or --csv. See --help.")
    for x, m in V: print(f"  {x:<26}{m:>5.0f} min  {'#' * round(m)}")
    w = max(V, key=lambda x: x[1]); print(f"  The longest part: {w[0]}."); show(total)


if __name__ == "__main__":
    main()
