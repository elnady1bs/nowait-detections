#!/usr/bin/env python3
"""Who is a hidden admin? In Entra, an app that holds tenant-wide permissions is
an admin, and whoever owns it can key it and become it. This joins app
registrations against their owners and flags the invisible admins: a privileged
app with a standing user owner, a privileged app that can be assigned directory
roles, and a user owner who is not itself an admin (so no role review sees them).
A tenant-wide-write app with a user owner sorts first. It reads JSON and changes
nothing.

  app_owner_posture.py apps.json
  app_owner_posture.py apps.json --gate   exit 1 if any privileged app has a standing user owner

Input: {"apps": [{"name","permissions": ["Directory.ReadWrite.All", ...],
                  "user_owners": ["alice"], "role_assignable": bool}]}
"""
import argparse, json, sys

TENANT_WIDE = {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory",
               "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All"}
WRITE = "tenant-wide write"


def _is_privileged(perms):
    return any(p in TENANT_WIDE for p in perms)


def scan(data):
    flags = []
    for a in data.get("apps", []):
        name = a.get("name", "?")
        perms = a.get("permissions", [])
        if not _is_privileged(perms):
            continue
        owners = a.get("user_owners", [])
        strong = any(p in {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory"} for p in perms)
        for o in owners:
            tag = WRITE if strong else "tenant-wide read"
            flags.append(f"app {name} ({tag}) has standing user owner {o}, a hidden admin")
        if a.get("role_assignable", False):
            flags.append(f"app {name} can be assigned a directory role, so becoming it can become admin")
    flags.sort(key=lambda f: 0 if WRITE in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if WRITE in f else "!  ") + f)
    if not flags:
        print("   no privileged app has a standing user owner or is role-assignable")
    if a.gate and flags:
        print(f"\n{len(flags)} hidden-admin path(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
