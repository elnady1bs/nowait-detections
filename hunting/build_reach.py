#!/usr/bin/env python3
"""What can a new branch reach? Reads the workflow files of a Git repository, on every branch, and lists each job
that gets secrets or a cloud token without an environment in front of it. Reads only. Never checks out, never runs anything.

  build_reach.py ~/code/shop            every branch
  build_reach.py ~/code/shop --new      only workflow files that differ from the default branch
"""
import argparse, os, re, subprocess, sys
import yaml

SECRET = re.compile(r"secrets(?:\.([A-Za-z_][\w-]*)|\[\s*['\"]([\w-]+)['\"]\s*\])")
ALL = re.compile(r"toJSON\(\s*secrets\s*\)|secrets\[\s*(?!['\"])", re.I)


def git(repo, *a):
    return subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, errors="replace").stdout


def write_id(p):
    return p == "write-all" or (isinstance(p, dict) and p.get("id-token") == "write")


def triggers(doc):
    on = doc.get("on", doc.get(True))  # YAML reads the word on as True
    return [on] if isinstance(on, str) else list(on or [])


def jobs(text):
    """One line for each job that can hold something of value."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return [{"job": "?", "why": ["the file cannot be read, look by hand"], "env": None, "on": []}]
    if not isinstance(doc, dict):
        return []
    top, out = yaml.safe_dump({k: v for k, v in doc.items() if k != "jobs"}), []
    for name, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        body = yaml.safe_dump(job, width=10**6) + top
        names = sorted({a or b for a, b in SECRET.findall(body)} - {"GITHUB_TOKEN"})
        why = ["ALL SECRETS"] if ALL.search(body) else []
        if job.get("secrets") == "inherit":
            why.append("ALL SECRETS, handed to " + str(job.get("uses")))
        why += names
        if write_id(job.get("permissions", doc.get("permissions"))):
            why.append("cloud token (id-token: write)")
        env = job.get("environment")
        if why:
            out.append({"job": name, "why": why, "env": env.get("name") if isinstance(env, dict) else env, "on": triggers(doc)})
    return out


def scan(repo, only_new=False):
    head = git(repo, "symbolic-ref", "--short", "refs/remotes/origin/HEAD").strip() or git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    refs = [r for r in git(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/remotes").split() if not r.endswith("/HEAD") and r != "origin"]
    seen, found = set(), []
    base = set(git(repo, "ls-tree", "-r", head, ".github/workflows").splitlines())
    for ref in sorted(refs, key=lambda r: r != head):
        for line in git(repo, "ls-tree", "-r", ref, ".github/workflows").splitlines():
            blob, path = line.split()[2], line.split("\t", 1)[1]
            if not path.endswith((".yml", ".yaml")) or (blob, path) in seen or (only_new and line in base):
                continue
            seen.add((blob, path))
            found += [{"ref": ref, "file": path, "new": line not in base, **j} for j in jobs(git(repo, "cat-file", "blob", blob))]
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo"); ap.add_argument("--new", action="store_true", help="only files that differ from the default branch")
    a = ap.parse_args()
    if not os.path.isdir(a.repo):
        sys.exit("not a folder: " + a.repo)
    rows = scan(a.repo, a.new); open_ = [r for r in rows if not r["env"]]
    for r in sorted(rows, key=lambda r: bool(r["env"])):
        print(f"{'OPEN ' if not r['env'] else 'check'}  {r['ref']}  {r['file']}  job {r['job']}" + (f"  environment {r['env']}" if r["env"] else ""))
        print("       " + ", ".join(r["why"]))
    print(f"\n{len(open_)} jobs hold something and have no environment. {len(rows) - len(open_)} have one: check that it has a branch rule or a reviewer, an environment without a rule stops nobody.")
    return 1 if open_ else 0


if __name__ == "__main__":
    sys.exit(main())
