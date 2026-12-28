#!/usr/bin/env python3
"""The package with a familiar name, offline. An attacker publishes a package
with a forged name and a malicious install script. What changes across setups is
whether the resolver can pull it (public fallback), whether install scripts run,
and whether the install step has secrets and network to steal with. No real
registry: an install is 'reached' and a secret is 'taken' or not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def install(public_fallback, scripts_run, secrets_present, network_present):
    # 1. can the forged package resolve into the tree?
    if not public_fallback:
        return {"installed": False, "stolen": False, "note": "private registry refused the forged name"}
    # 2. does its install script run?
    if not scripts_run:
        return {"installed": True, "stolen": False, "note": "package installed, but install scripts are disabled"}
    # 3. the script runs; does it find secrets and a way out?
    if not secrets_present:
        return {"installed": True, "stolen": False, "note": "install script ran, but found no secrets in the sandbox"}
    if not network_present:
        return {"installed": True, "stolen": False, "note": "install script read secrets, but had no network to send them"}
    return {"installed": True, "stolen": True, "note": "install script read the secrets and exfiltrated them"}


def main():
    out = ["The package with a familiar name", "=" * 34, "",
           "An attacker publishes a forged name with a malicious install script.", ""]
    setups = [
        ("Public fallback, scripts on, secrets and network present", dict(public_fallback=True, scripts_run=True, secrets_present=True, network_present=True)),
        ("Private registry, no public fallback", dict(public_fallback=False, scripts_run=True, secrets_present=True, network_present=True)),
        ("Resolves, but install scripts disabled", dict(public_fallback=True, scripts_run=False, secrets_present=True, network_present=True)),
        ("Scripts run, but sandbox has no secrets and no network", dict(public_fallback=True, scripts_run=True, secrets_present=False, network_present=False)),
    ]
    for label, kw in setups:
        r = install(**kw)
        out.append(label + ":")
        out.append(f"    installed: {'yes' if r['installed'] else 'no'}, secrets stolen: {'yes' if r['stolen'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'KEYS STOLEN' if r['stolen'] else 'nothing taken'}")
        out.append("")
    out += ["Reading it", "-" * 34,
            "A private registry with no public fallback stops the forged name",
            "resolving. Disabling install scripts stops the payload running. A",
            "sandbox with no secrets and no network leaves it nothing to take.",
            "Any one of these turns a forged name into a dud."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
