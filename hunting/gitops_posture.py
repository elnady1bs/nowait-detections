#!/usr/bin/env python3
"""Is the repo the cluster's unguarded admin? GitOps makes write access to the
deploy repo an administrative path into the cluster. This reads a description of
the GitOps setup and flags the gaps: a controller with cluster-admin, a synced
branch with no required review or signed commits, and a controller that does not
verify signatures. A cluster-admin controller (one approved change is total)
sorts first. It reads JSON and changes nothing.

  gitops_posture.py gitops.json
  gitops_posture.py gitops.json --gate   exit 1 if a merged change could be cluster-admin

Input: {"controller_cluster_admin": bool, "branch_requires_review": bool,
        "signed_commits_required": bool, "controller_verifies_signatures": bool}
"""
import argparse, json, sys

TOTAL = "controller holds cluster-admin"


def scan(g):
    flags = []
    if g.get("controller_cluster_admin", False):
        flags.append(f"{TOTAL}: one approved change can be total")
    if not g.get("branch_requires_review", False):
        flags.append("the synced branch does not require review: one account can land a change")
    if not g.get("signed_commits_required", False):
        flags.append("signed commits are not required on the deploy repo")
    if not g.get("controller_verifies_signatures", False):
        flags.append("the controller does not verify signatures, so an unsigned change is applied")
    flags.sort(key=lambda f: 0 if f.startswith(TOTAL) else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    g = json.load(open(a.file, encoding="utf-8"))
    flags = scan(g)
    for f in flags:
        print(("!! " if f.startswith(TOTAL) else "!  ") + f)
    if not flags:
        print("   controller is scoped, the branch requires signed, reviewed commits, and signatures are verified")
    if a.gate and flags:
        print(f"\n{len(flags)} GitOps gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
