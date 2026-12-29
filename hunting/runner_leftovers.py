#!/usr/bin/env python3
"""What did yesterday's build leave on the build server? Take a picture of the home folder when it is clean, and compare after a job. It reads files and changes nothing.

  runner_leftovers.py picture /home/runner > clean.json
  runner_leftovers.py compare /home/runner clean.json        exit 1 if something is new or changed

The first lines are the places where a leftover runs by itself in the next job. A program that is still running is not in this picture: look at the list of processes too."""
import hashlib, json, os, re, sys

RUNS = [(r"(^|/)\.(bashrc|profile|bash_profile|zshrc|zshenv|bash_env)$", "a shell reads it at each start"), (r"(^|/)\.gitconfig$|(^|/)hooks/|(^|/)\.config/git/", "git reads it in each job"), (r"(^|/)(\.local/)?bin/", "a program in the search path"), (r"(^|/)\.(npmrc|pypirc|pip/)|\.config/pip|settings\.xml$|\.docker/config\.json$|\.cargo/config", "a package tool reads it"), (r"\.config/(systemd|autostart)|crontab", "it starts by itself"), (r"\.ssh/", "it opens a door")]


def picture(root):
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f); k = os.path.relpath(p, root)
            try: out[k] = "link to " + os.readlink(p) if os.path.islink(p) else hashlib.sha256(open(p, "rb").read()).hexdigest() + ("x" if os.access(p, os.X_OK) else "")
            except OSError: out[k] = "not readable"
    return out


def compare(clean, now):
    out = []
    for k in sorted(set(now) | set(clean)):
        if now.get(k) == clean.get(k): continue
        what = "gone" if k not in now else "new" if k not in clean else "changed"; why = next((w for r, w in RUNS if re.search(r, k)), "")
        out.append((0 if why and what != "gone" else 1, f"{what}: {k}" + (f" ({why})" if why else "")))
    return [t for _, t in sorted(out)]


def main(a):
    if len(a) == 2 and a[0] == "picture": print(json.dumps(picture(a[1]), indent=0)); return 0
    if len(a) == 3 and a[0] == "compare":
        f = compare(json.load(open(a[2])), picture(a[1])); [print("!! " + x) for x in f]
        if not f: print("   nothing is new and nothing changed")
        return 1 if f else 0
    print(__doc__); return 2


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
