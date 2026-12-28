#!/usr/bin/env python3
"""Can a forged package name reach our build? A pipeline that resolves packages
by name from the public registry trusts a forgeable string. This reads a
description of the dependency setup and flags the gaps: a resolver that falls
back to the public registry for internal scopes (dependency confusion), no
lockfile pinning with integrity, install scripts enabled, and a build with
secrets and network at install time. A public fallback on internal scopes sorts
first. It reads JSON and changes nothing.

  dependency_posture.py build.json
  dependency_posture.py build.json --gate   exit 1 if a forged package could reach secrets

Input: {"public_fallback_for_internal": bool, "lockfile_pinned": bool,
        "install_scripts_enabled": bool, "install_has_secrets": bool, "install_has_network": bool}
"""
import argparse, json, sys

CONFUSION = "public fallback"


def scan(b):
    flags = []
    if b.get("public_fallback_for_internal", False):
        flags.append(f"the resolver uses a {CONFUSION} for internal scopes: a public package can shadow yours")
    if not b.get("lockfile_pinned", False):
        flags.append("dependencies are not pinned with an integrity-checked lockfile")
    if b.get("install_scripts_enabled", False):
        flags.append("install scripts run by default: a package's postinstall executes on install")
    if b.get("install_has_secrets", False):
        flags.append("the install/build step has secrets in reach: a malicious install can read them")
    if b.get("install_has_network", False):
        flags.append("the install/build step has outbound network: a malicious install can exfiltrate")
    flags.sort(key=lambda f: 0 if CONFUSION in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    b = json.load(open(a.file, encoding="utf-8"))
    flags = scan(b)
    for f in flags:
        print(("!! " if CONFUSION in f else "!  ") + f)
    if not flags:
        print("   pinned from a private registry with no public fallback, install scripts off, no secrets or network at install")
    if a.gate and flags:
        print(f"\n{len(flags)} dependency gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
