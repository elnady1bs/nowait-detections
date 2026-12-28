#!/usr/bin/env python3
"""The git repo was the real cluster admin, offline. An attacker lands a change
in the deploy repo. What changes across setups is whether review stops it
getting in, whether the controller verifies signatures, and whether the
controller is cluster-admin (so an applied change is total) or scoped (so it is
contained). No real cluster: a 'reach' counts what an applied change could do.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

CLUSTER = 10000  # resources a cluster-admin controller could affect


def attack(review_required, signatures_verified, controller_cluster_admin):
    # 1. get the change into the synced branch
    if review_required:
        return {"applied": False, "reach": 0, "note": "required review blocked the change"}
    # 2. the controller decides whether to apply it
    if signatures_verified:
        return {"applied": False, "reach": 0, "note": "controller refused an unsigned change"}
    # 3. the change is applied; its blast radius depends on the controller's scope
    reach = CLUSTER if controller_cluster_admin else 100
    note = "applied cluster-wide (controller is cluster-admin)" if controller_cluster_admin else "applied within one app (controller is scoped)"
    return {"applied": True, "reach": reach, "note": note}


def main():
    out = ["The git repo was the real cluster admin", "=" * 40, "",
           "An attacker lands a privileged manifest in the deploy repo.", ""]
    setups = [
        ("No review, no signature check, cluster-admin controller", dict(review_required=False, signatures_verified=False, controller_cluster_admin=True)),
        ("Required review on the synced branch", dict(review_required=True, signatures_verified=False, controller_cluster_admin=True)),
        ("No review, but the controller verifies signatures", dict(review_required=False, signatures_verified=True, controller_cluster_admin=True)),
        ("No review, no signature check, but a scoped controller", dict(review_required=False, signatures_verified=False, controller_cluster_admin=False)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    applied: {'yes' if r['applied'] else 'no'}, resources reachable: {r['reach']:,}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'CLUSTER GONE' if r['reach']>=CLUSTER else ('contained to one app' if r['applied'] else 'blocked')}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "Required review or signature verification blocks the change from",
            "being applied. A scoped controller does not block it, but caps it",
            "to one app instead of the whole cluster. Guard the repo path, and",
            "never let the controller be cluster-admin."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
