#!/usr/bin/env python3
"""Which workflows run an outside pull request's code with our secrets? This is
the pwn request (GitHub Security Lab): a pull_request_target workflow that also
checks out the PR head runs the fork's code with the base repository's secrets and
a write token. This reads a description of each workflow and flags that shape. It
reads JSON and changes nothing.

  pwn_request_audit.py workflows.json
  pwn_request_audit.py workflows.json --gate   exit 1 on the pwn-request shape

Input: {"workflows": [{"name", "trigger": "pull_request"|"pull_request_target"|
                      "push", "checks_out_pr_head": bool, "has_secrets": bool,
                      "write_token": bool}]}
"""
import argparse, json, sys

def grade(w):
    trigger = str(w.get("trigger", "")).lower()
    pr_head = bool(w.get("checks_out_pr_head", False))
    secrets = bool(w.get("has_secrets", False))
    write = bool(w.get("write_token", False))
    flags = []
    # the dangerous shape: a privileged trigger runs the PR's code with power
    if trigger == "pull_request_target" and pr_head and (secrets or write):
        held = []
        if secrets:
            held.append("secrets")
        if write:
            held.append("a write token")
        flags.append(f"pull_request_target checks out the PR head and holds {', '.join(held)}")
    elif trigger == "pull_request_target" and pr_head:
        flags.append("pull_request_target checks out the PR head (no secrets found, still risky)")
    return {"name": w.get("name", "?"), "flags": flags,
            "dangerous": trigger == "pull_request_target" and pr_head and (secrets or write)}

def scan(workflows):
    return [grade(w) for w in workflows]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    wfs = data.get("workflows", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(wfs):
        if r["flags"]:
            print(("!! " if r["dangerous"] else "!  ") + f"{r['name']}: " + "; ".join(r["flags"]))
            if r["dangerous"]:
                bad += 1
        else:
            print(f"   {r['name']}: no fork code runs with secrets")
    if a.gate and bad:
        print(f"\n{bad} workflow(s) run a fork PR's code with secrets or a write token.")
        sys.exit(1)

if __name__ == "__main__":
    main()
