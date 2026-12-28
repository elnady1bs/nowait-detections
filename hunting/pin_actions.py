#!/usr/bin/env python3
"""Which of our workflows trust an action by a name that can move? Reads GitHub
Actions workflow files and lists every third-party action, with how it is pinned:
by a full commit SHA, which is immutable, or by a tag or branch, which the runner
resolves fresh every run and which the action's owner, or whoever steals their
token, can move to new code. It reads YAML and runs nothing.

  pin_actions.py .github/workflows/*.yml
  pin_actions.py .github/workflows --gate       exit 1 if any third-party action is not SHA-pinned

A tag like @v4 is a label, not a version: the same label can point at different
code tomorrow. A full 40-character SHA names one commit forever. Keep the version
in a trailing comment for humans; GitHub uses the SHA.
"""
import argparse, os, re, sys

SHA = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"""^\s*-?\s*uses\s*:\s*["']?([^"'#\s]+)["']?""", re.M)
FIRST_PARTY = ("actions/", "github/")

def classify(ref):
    """ref is the part after @. Return 'sha', 'tag', or 'branch-or-tag'."""
    if SHA.match(ref): return "sha"
    # a short sha (7-39 hex) is still mutable in practice and ambiguous
    if re.match(r"^[0-9a-f]{7,39}$", ref): return "short-sha"
    return "tag"

def scan_text(text, name="workflow"):
    out = []
    for m in USES.finditer(text):
        spec = m.group(1)
        if spec.startswith("./") or spec.startswith("docker://"):
            continue  # local action or docker image, not a tag-pinned action
        if "@" not in spec:
            out.append({"uses": spec, "ref": None, "pin": "no-ref",
                        "first_party": spec.startswith(FIRST_PARTY)}); continue
        action, ref = spec.rsplit("@", 1)
        out.append({"uses": action, "ref": ref, "pin": classify(ref),
                    "first_party": action.startswith(FIRST_PARTY)})
    return out

def scan_file(path):
    return scan_text(open(path, encoding="utf-8", errors="replace").read(), path)

def walk(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                files += [os.path.join(root, n) for n in names if n.endswith((".yml", ".yaml"))]
        else:
            files.append(p)
    return files

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    bad = 0
    rows = []
    for f in walk(a.paths):
        for u in scan_file(f):
            u["file"] = f
            rows.append(u)
            moveable = u["pin"] in ("tag", "short-sha", "no-ref")
            if moveable and not a.json:
                mark = "!" if not u["first_party"] else "~"
                print(f"{mark} {f}: {u['uses']}@{u['ref']}  ({u['pin']}, can move)")
            if moveable and not u["first_party"]:
                bad += 1
    if a.json:
        import json; print(json.dumps(rows, indent=2))
    if a.gate and bad:
        print(f"\n{bad} third-party action(s) are not pinned to a commit SHA.")
        sys.exit(1)

if __name__ == "__main__":
    main()
