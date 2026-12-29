#!/usr/bin/env python3
"""Which links to our Azure storage are out there, and how long do they work? It searches text files for links with a signature. It reads files and changes nothing, and it never prints the signature.

  storage_links.py FOLDER-OR-FILE [...] [--days 7] [--today 2026-12-29]      exit 1 if a link is open too wide

Look in wikis, tickets, mail exports, source code and chat exports. Each place that has the link has the data."""
import argparse, datetime, os, re, sys
from urllib.parse import parse_qs, urlparse

URL = re.compile(r"https?://[^\s\"'<>)\]]+[?&][^\s\"'<>)\]]*\bsig=[^\s\"'<>)\]]+", re.I); RIGHTS = {"r": "read", "w": "write", "d": "delete", "l": "list", "a": "add", "c": "create"}


def judge(url, today, days):
    u, q = urlparse(url), {k: v[0] for k, v in parse_qs(url.split("?", 1)[1]).items()}; bad = []
    sp = q.get("sp", ""); what = "account" if "ss" in q else {"c": "container", "b": "file", "d": "folder"}.get(q.get("sr"), "?")
    if q.get("se"):
        end = datetime.date.fromisoformat(q["se"][:10]); left = (end - today).days
        if left < 0: return f"{u.hostname}{u.path}: ended on {end}", []
        if left > days: bad.append(f"works for {left} more days")
    elif "si" not in q: bad.append("no end date and no policy")
    if set(sp) & set("wdac"): bad.append("can " + ", ".join(RIGHTS[c] for c in "acwd" if c in sp))
    if what in ("account", "container"): bad.append(f"opens the whole {what}")
    if "si" not in q and "skoid" not in q: bad.append("signed with the key of the account: only a new key stops it")
    if "http" in q.get("spr", "https,http").split(","): bad.append("also without encryption")
    return f"{u.hostname}{u.path}", bad


def search(paths, today, days=7):
    out = []
    for p in paths:
        for f in ([p] if os.path.isfile(p) else sorted(os.path.join(d, x) for d, _, fs in os.walk(p) for x in fs)):
            try: text = open(f, encoding="utf-8", errors="replace").read()
            except OSError: continue
            for n, line in enumerate(text.replace("&amp;", "&").splitlines(), 1): out += [(f, n, *judge(u, today, days)) for u in URL.findall(line)]
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("path", nargs="+"); a.add_argument("--days", type=int, default=7); a.add_argument("--today", default=datetime.date.today().isoformat()); a = a.parse_args()
    f = search(a.path, datetime.date.fromisoformat(a.today), a.days)
    for p, n, u, bad in f: print(f"{'!!' if bad else '  '} {p}, line {n}: {u}" + "".join(f"\n     {b}" for b in bad))
    print(f"   {len(f)} links with a signature"); return 1 if any(x[3] for x in f) else 0


if __name__ == "__main__": sys.exit(main())
