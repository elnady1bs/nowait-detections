#!/usr/bin/env python3
"""The app owner was the real admin, offline. An attacker who owns a privileged
app tries to add a secret, become the app, and grant itself a role. What changes
across setups is whether the app has tenant-wide power, whether a non-owner can
add its credential, and whether a service principal can be assigned a role. No
real tenant: a 'secret' is a flag and 'directory' is a count of objects reached.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

DIRECTORY = 10000  # objects a tenant-wide app can touch


def attack(app_tenant_wide, owner_can_add_secret, role_assignable):
    if not owner_can_add_secret:
        return {"reached": 0, "role": False, "note": "could not add a credential: not permitted"}
    # becomes the app
    reached = DIRECTORY if app_tenant_wide else 50
    role = app_tenant_wide and role_assignable
    note = "became the app"
    note += f"; reached {reached} objects"
    note += "; granted itself a privileged role" if role else "; could not grant a role"
    return {"reached": reached, "role": role, "note": note}


def main():
    out = ["The app owner was the real admin", "=" * 34, "",
           "An attacker who owns a privileged app tries to key it and crown itself.", ""]
    setups = [
        ("Tenant-wide app, owner can key it, role-assignable", dict(app_tenant_wide=True, owner_can_add_secret=True, role_assignable=True)),
        ("Least-privilege app (no tenant-wide power)", dict(app_tenant_wide=False, owner_can_add_secret=True, role_assignable=True)),
        ("Tenant-wide app, but only a controlled process can key it", dict(app_tenant_wide=True, owner_can_add_secret=False, role_assignable=True)),
        ("Tenant-wide app, keyed, but no role to a service principal", dict(app_tenant_wide=True, owner_can_add_secret=True, role_assignable=False)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    objects reached: {r['reached']:,}, self-crowned: {'yes' if r['role'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'ADMIN + PERSISTENCE' if r['role'] else ('reached data, no persistence' if r['reached']>50 else 'little reached')}")
        out.append("")
    out += ["Reading it", "-" * 34,
            "Shrinking the app's permissions makes becoming it small. Separating",
            "who can key it stops the owner minting a credential. Blocking roles",
            "to service principals stops the app crowning itself. Shrink and",
            "separate first; the rest caps what a keyed app can still do."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
