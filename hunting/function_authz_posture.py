#!/usr/bin/env python3
"""Is any admin function open to a normal user? Broken function-level
authorization is an absence: an endpoint that checks login but not role. This
reads a description of the API's routes and flags the gaps: an admin endpoint
with no server-side role check, a route whose authorization decision is 'ui_only'
(the gate is in the screen), and a route with no authorization decision at all
(fails open). An admin endpoint with no check sorts first. It reads JSON and
changes nothing.

  function_authz_posture.py routes.json
  function_authz_posture.py routes.json --gate   exit 1 if any admin endpoint is reachable by a user

Input: {"routes": [{"path","admin": bool,"authz": "role"|"ui_only"|"none"}]}
"""
import argparse, json, sys

OPEN = "admin endpoint"


def scan(data):
    flags = []
    for r in data.get("routes", []):
        path = r.get("path", "?")
        admin = r.get("admin", False)
        authz = r.get("authz", "none")
        if admin and authz in ("ui_only", "none"):
            how = "has no server-side role check" if authz == "none" else "is gated only in the UI"
            flags.append(f"{OPEN} {path} {how}: a user token can call it")
        elif not admin and authz == "none":
            flags.append(f"route {path} has no authorization decision (fails open)")
    flags.sort(key=lambda f: 0 if f.startswith(OPEN) else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if f.startswith(OPEN) else "!  ") + f)
    if not flags:
        print("   every admin endpoint checks the role server-side, and no route fails open")
    if a.gate and flags:
        print(f"\n{len(flags)} authorization gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
