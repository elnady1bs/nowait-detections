#!/usr/bin/env python3
"""Which secrets in our cluster hold a token that never ends, and who still uses them? Reads a list without any token in it. No network.

  kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token --no-headers -o custom-columns='A:.metadata.namespace,B:.metadata.name,C:.metadata.annotations.kubernetes\\.io/service-account\\.name,D:.metadata.creationTimestamp,E:.metadata.labels.kubernetes\\.io/legacy-token-last-used,F:.metadata.labels.kubernetes\\.io/legacy-token-invalid-since' > old.txt
  old_tokens.py old.txt [--admins ns/account ...]

The list has names and dates only. Do not export the secrets themselves: then the file is worth as much as the tokens.
--admins: accounts with big rights. hunting/pod_reach.py tells you which they are. They come first.
The cluster writes the day of the last use, in every cluster since Kubernetes 1.28. "never" can also mean: not since that update.
The cluster cleans up by itself only what it made by itself, before version 1.24. A secret that a person made stays forever.
"""
import argparse, datetime, sys

DAY = lambda s: datetime.date.fromisoformat(s[:10])


def read(text):
    out = []
    for l in text.splitlines():
        p = l.split()
        if len(p) == 6: out.append(dict(zip(("ns", "name", "account", "made", "used", "stopped"), [None if x == "<none>" else x for x in p])))
    return out


def look(rows, today, admins=()):
    out = []
    for r in rows:
        who = f"{r['ns']}/{r['account']}"; quiet = (today - DAY(r["used"])).days if r["used"] else None; age = (today - DAY(r["made"])).days
        if r["stopped"]: rank, do = 3, "the cluster stopped it already. Delete the secret"
        elif quiet is None or quiet > 90: rank, do = 1, "nobody uses it. Mark it as stopped today, delete it in two weeks"
        else: rank, do = 2, "in use. Find the program with hunting/token_story.py, give it a short token, then delete this one"
        out.append({**r, "who": who, "age": age, "quiet": quiet, "do": do, "admin": who in admins, "rank": rank - (4 if who in admins and rank < 3 else 0)})
    return sorted(out, key=lambda r: (r["rank"], -r["age"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--admins", nargs="*", default=[]); a.add_argument("--today", type=DAY, default=datetime.date.today()); a = a.parse_args()
    rows = look(read(open(a.file).read()), a.today, a.admins)
    for r in rows:
        print(f"{'BIG RIGHTS  ' if r['admin'] else ''}{r['who']}, secret {r['name']}\n  made {r['age']} days ago, last used {'never' if r['quiet'] is None else 'today' if r['quiet'] < 1 else 'yesterday' if r['quiet'] == 1 else str(r['quiet']) + ' days ago'}\n  {r['do']}")
    print(f"\n{len(rows)} tokens without an end." if rows else "No token without an end.")
    if any(r["rank"] in (1, -3) for r in rows): print("To stop one and keep the way back: kubectl label secret NAME -n NAMESPACE kubernetes.io/legacy-token-invalid-since=" + a.today.isoformat())
    sys.exit(1 if rows else 0)


if __name__ == "__main__": main()
