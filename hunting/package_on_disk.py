#!/usr/bin/env python3
"""Is one version of a package on this disk? Looks at names and small text files. Never starts the program, never asks it for its version.
Asking a bad program for its version means running it.

  package_on_disk.py zotero-mcp-server 0.18.1 --also ~/.cache/zotero-mcp/.r
"""
import argparse, json, os, re, sys

norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()


def look(name, version, roots, also=()):
    """(what, path) for each trace. Other versions are listed too, because an old copy shows that the package was here."""
    out, want = [], norm(name)
    for root in roots:
        for d, dirs, names in os.walk(os.path.expanduser(root), onerror=lambda e: out.append(("cannot look", e.filename))):
            for x in list(dirs) + names:
                m = re.fullmatch(r"(.+?)-(\d[^-]*)(?:\.dist-info|\.egg-info|-.*\.whl|\.tar\.gz)", x)
                if m and norm(m[1]) == want: out.append(("THIS VERSION" if m[2] == version else f"other version {m[2]}", os.path.join(d, x)))
            if "package.json" in names and os.path.join("node_modules", *name.split("/")) == os.path.join(*d.split(os.sep)[-1 - len(name.split("/")):]):
                try: v = json.load(open(os.path.join(d, "package.json"))).get("version")
                except (OSError, ValueError): v = "?"
                out.append(("THIS VERSION" if v == version else f"other version {v}", d))
    out += [("TRACE", os.path.expanduser(p)) for p in also if os.path.lexists(os.path.expanduser(p))]
    return sorted(set(out), key=lambda r: (r[0] not in ("THIS VERSION", "TRACE"), r[0] == "cannot look", r))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("name"); a.add_argument("version"); a.add_argument("roots", nargs="*", default=["~"]); a.add_argument("--also", action="append", default=[], help="a file that only the bad version leaves")
    a = a.parse_args(); rows = look(a.name, a.version, a.roots, a.also); hit = [r for r in rows if r[0] in ("THIS VERSION", "TRACE")]
    for r in rows: print(f"{r[0]:22} {r[1]}")
    print("\nFOUND. Do not start the program. Take the computer off the network and call." if hit else "\nNot found in these folders. It can have been here and gone: a cache can be cleaned, a container is somewhere else.")
    sys.exit(1 if hit else 0)


if __name__ == "__main__":
    main()
