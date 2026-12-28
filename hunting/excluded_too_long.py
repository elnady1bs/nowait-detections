#!/usr/bin/env python3
"""Who has been excluded from the policy for too long? An exclusion is meant to be
short: a person while they travel, an account during a migration. This reads the
members of your exclusion groups with the date each was added, and flags anyone
excluded longer than your review window, or who added themselves. It reads JSON
and changes nothing.

  excluded_too_long.py members.json --days 90

Each member:
  {"group":"ca-exclude-travel","user":"...","added":"2026-01-01","self_joined":true}
"""
import argparse, datetime as dt, json, sys

def _days_since(d, today):
    try:
        return (today - dt.date.fromisoformat(str(d)[:10])).days
    except Exception:
        return None

def look(members, window, today):
    hits = []
    for m in members:
        age = _days_since(m.get("added"), today)
        stale = age is not None and age > window
        if stale or m.get("self_joined"):
            hits.append({"group": m.get("group", "?"), "user": m.get("user", "?"),
                         "age": age, "self_joined": bool(m.get("self_joined")), "stale": stale})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--today", default=dt.date.today().isoformat())
    a = ap.parse_args()
    members = json.load(open(a.file, encoding="utf-8"))
    today = dt.date.fromisoformat(a.today)
    hits = look(members, a.days, today)
    for h in hits:
        why = []
        if h["stale"]:
            why.append(f"excluded {h['age']} days")
        if h["self_joined"]:
            why.append("self-joined")
        print(f"! {h['group']}: {h['user']} ({', '.join(why)})")
    if not hits:
        print("No stale or self-joined members in the exclusion groups.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
