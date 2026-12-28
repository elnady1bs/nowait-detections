#!/usr/bin/env python3
"""Which pods can become their node? The escape in this path needs privilege:
a pod that is privileged, shares the host's namespaces, or mounts the host
filesystem. This reads pod specs and flags every one that can, unless it is on
the recorded exception list. A privileged pod (the full escape) sorts first; a
single host mount sorts after. It reads JSON and changes nothing.

  pod_privilege_posture.py pods.json
  pod_privilege_posture.py pods.json --gate   exit 1 if any unexcepted pod can escape

Input: {"exceptions": ["kube-system/cni", "kube-system/node-agent"],
        "pods": [{"ns","name","privileged": bool,"hostPID": bool,
                  "hostNetwork": bool,"hostPath": bool,"addedCaps": ["SYS_ADMIN"]}]}
"""
import argparse, json, sys

FULL = "is privileged"  # marks the full-escape flags, sorted first


def scan(data):
    exc = set(data.get("exceptions", []))
    flags = []
    for p in data.get("pods", []):
        ref = f"{p.get('ns','?')}/{p.get('name','?')}"
        if ref in exc:
            continue
        if p.get("privileged", False):
            flags.append(f"pod {ref} {FULL}")
        if p.get("hostPID", False) or p.get("hostNetwork", False):
            flags.append(f"pod {ref} shares a host namespace (hostPID/hostNetwork)")
        if p.get("hostPath", False):
            flags.append(f"pod {ref} mounts the host filesystem (hostPath)")
        for c in p.get("addedCaps", []):
            flags.append(f"pod {ref} adds capability {c}")
    # the full escape (privileged) first; the narrower doors after
    flags.sort(key=lambda f: 0 if FULL in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if FULL in f else "!  ") + f)
    if not flags:
        print("   no pod outside the exception list can become its node")
    if a.gate and flags:
        print(f"\n{len(flags)} unexcepted escape path(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
