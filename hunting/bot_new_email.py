#!/usr/bin/env python3
"""Did a bot suddenly write with another address? For each name that contains the text, compares the author emails on all branches
with those on the default branch, and lists the commits with an address that the default branch has never seen. Reads only.

  bot_new_email.py ~/code/shop --name bot --name automation
"""
import argparse, subprocess, sys


def log(repo, *a):
    r = subprocess.run(["git", "-C", repo, "log", "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%s", *a], capture_output=True, text=True, errors="replace").stdout
    return [l.split("\x1f") for l in r.splitlines()]


def strange(repo, names, main="HEAD"):
    mine = lambda n: any(x.lower() in n.lower() for x in names)
    known = {}
    for _, n, e, *_ in log(repo, main):
        if mine(n): known.setdefault(n, {}).setdefault(e.lower(), 0); known[n][e.lower()] += 1
    return known, [c for c in log(repo, "--all", "--not", main) if mine(c[1]) and c[2].lower() not in known.get(c[1], {})]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo"); ap.add_argument("--name", action="append", required=True); ap.add_argument("--main", default="HEAD")
    a = ap.parse_args(); known, bad = strange(a.repo, a.name, a.main)
    for n, m in known.items():
        print(f"known    {n}: " + ", ".join(f"{e} ({c})" for e, c in m.items()))
    for h, n, e, t, s in bad:
        print(f"STRANGE  {h[:10]}  {t}  {n} <{e}>  {s}")
    print(f"\n{len(bad)} commits from an address that the default branch has never seen.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
