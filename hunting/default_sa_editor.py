#!/usr/bin/env python3
"""Which of our VMs run as a default service account that holds Editor on the
project? In Google Cloud a VM that names no service account is attached the
Compute Engine default service account, and (without the org policy) that account
is granted roles/editor on the whole project. A web bug on one such VM reads the
account's token from the metadata server and owns the project. This reads project
IAM and VM configs and flags the dangerous pairing. It reads JSON and changes
nothing.

  default_sa_editor.py projects.json
  default_sa_editor.py projects.json --gate   exit 1 if any default SA holds Editor

Input: {"projects": [{"id", "bindings": [{"role","members":[...]}],
                       "vms": [{"name","serviceAccount"}]}]}
A default service account is one whose email ends in the Google-managed default
suffixes (compute or App Engine). Editor/Owner on such an account is the finding.
"""
import argparse, json, sys

DEFAULT_SUFFIXES = ("-compute@developer.gserviceaccount.com",
                    "@developer.gserviceaccount.com",
                    "@appspot.gserviceaccount.com",
                    "@cloudservices.gserviceaccount.com")
BROAD_ROLES = ("roles/editor", "roles/owner")

def is_default_sa(email):
    e = str(email).replace("serviceAccount:", "").strip().lower()
    return any(e.endswith(s) for s in DEFAULT_SUFFIXES)

def grade(project):
    flags = []
    broad_defaults = set()
    for b in project.get("bindings", []):
        if str(b.get("role", "")).lower() in BROAD_ROLES:
            for m in b.get("members", []):
                if is_default_sa(m):
                    broad_defaults.add(str(m).replace("serviceAccount:", "").strip().lower())
    vms_on_default = []
    for vm in project.get("vms", []):
        sa = str(vm.get("serviceAccount", "")).replace("serviceAccount:", "").strip().lower()
        if sa and is_default_sa(sa):
            vms_on_default.append((vm.get("name", "?"), sa))
    for sa in sorted(broad_defaults):
        on_it = [n for n, s in vms_on_default if s == sa]
        flags.append(f"default service account {sa} holds a broad role"
                     + (f" ({len(on_it)} VM(s) run as it)" if on_it else ""))
    escalates = bool(broad_defaults) and any(s in broad_defaults for _, s in vms_on_default)
    return {"id": project.get("id", "?"), "flags": flags, "escalates": escalates,
            "vms_on_default": vms_on_default}

def scan(projects):
    return [grade(p) for p in projects]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    projects = data.get("projects", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(projects):
        if r["flags"]:
            for f in r["flags"]:
                print(f"! {r['id']}: {f}")
            if r["escalates"]:
                bad += 1
        else:
            print(f"  {r['id']}: no default service account holds a broad role")
    if a.gate and bad:
        print(f"\n{bad} project(s) run a VM as a default service account that holds Editor.")
        sys.exit(1)

if __name__ == "__main__":
    main()
