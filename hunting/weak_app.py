#!/usr/bin/env python3
"""Which of our applications still carry the weak version of a package? Reads package-lock.json, yarn.lock and pnpm-lock.yaml below a folder. No network, and it runs nothing.

  weak_app.py ~/code
  weak_app.py ~/code --range next:16.0.0:16.0.7

Without --range it looks for React2Shell (CVE-2025-55182): the server packages of React 19. The first safe versions are 19.0.1, 19.1.2 and 19.2.1, as React says. Later fixes exist for other holes in the same packages, so take the newest one.
--range name:from:safe means: weak from the first version, safe from the second. A clean lock file says nothing about the server. Look also at what really runs: node -p "require('PACKAGE/package.json').version"
"""
import argparse, json, pathlib, re, sys

RSC = [f"react-server-dom-{x}" for x in ("webpack", "parcel", "turbopack")]
DEFAULT = [(p, a, b) for p in RSC for a, b in (("19.0.0", "19.0.1"), ("19.1.0", "19.1.2"), ("19.2.0", "19.2.1"))]
v = lambda s: tuple(int(x) for x in re.match(r"(\d+)\.(\d+)\.(\d+)", s).groups()) if re.match(r"\d+\.\d+\.\d+", s or "") else None


def packages(f):
    """yields (name, version) for one lock file"""
    t = f.read_text(encoding="utf-8-sig", errors="replace")
    if f.name == "package-lock.json":
        d = json.loads(t)
        for k, p in (d.get("packages") or {}).items():
            if k: yield p.get("name") or k.split("node_modules/")[-1], p.get("version")
        def old(x):
            for n, p in (x or {}).items(): yield n, p.get("version"); yield from old(p.get("dependencies"))
        if not d.get("packages"): yield from old(d.get("dependencies"))
    elif f.name == "yarn.lock":
        for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version:? "?([\w.-]+)', t, re.M): yield m.groups()
    else:
        for m in re.finditer(r"^\s{2}['\"]?/?(@?[^@\s'\"(]+)@(\d[\w.-]*)", t, re.M): yield m.groups()


def look(root, ranges=DEFAULT):
    out, seen, nxt = [], 0, []
    for f in sorted(p for n in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") for p in pathlib.Path(root).rglob(n) if "node_modules" not in p.parts):
        try: ps = set(packages(f))
        except (ValueError, AttributeError): out.append((f, "?", "?", "cannot read this file")); continue
        seen += 1
        for n, ver in sorted(ps, key=str):
            for name, a, b in ranges:
                if n == name and v(ver) and (v(a) <= v(ver) < v(b) or (v(ver) == v(b) and "-" in ver)): out.append((f, n, ver, f"take {b} or newer"))
        nxt += [(f, ver) for n, ver in ps if n == "next" and v(ver) and v(ver)[0] >= 15]
    return out, seen, nxt


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("folder"); a.add_argument("--range", action="append", default=[]); a = a.parse_args()
    R = [tuple(x.rsplit(":", 2)) for x in a.range]
    if any(len(r) != 3 or not v(r[1]) or not v(r[2]) for r in R): sys.exit("--range needs name:from:safe, for example next:16.0.0:16.0.7")
    out, seen, nxt = look(a.folder, R or DEFAULT)
    for f, n, ver, w in out: print(f"WEAK   {f}\n       {n} {ver}: {w}")
    if not R:
        for f, ver in nxt: print(f"CHECK  {f}\n       next {ver}: Next.js carries these packages inside itself, so the lock file does not show them. Compare with the list of Next.js.")
    print(f"\n{seen} lock files read, {len(out)} weak." if seen else "No lock file found."); sys.exit(1 if out else 0)


if __name__ == "__main__":
    main()
