#!/usr/bin/env python3
"""The computer that said it was a domain controller, offline. An attacker with a
stolen privileged account tries to register a rogue DC and push a silent change.
What changes across setups is whether DC-registration rights are tiered (so the
stolen account cannot register a DC), whether the directory accepts replication
only from known DCs (so a rogue peer's push is refused), and whether directory
state is reconciled against the change log (so a landed change is seen). No real
AD: the change lands or not, and is seen or not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def run(dc_rights_tiered, known_peers_only, reconcile):
    # 1. can the stolen account register a rogue DC at all?
    if dc_rights_tiered:
        return {"registered": False, "landed": False, "seen": False,
                "note": "the stolen account was not in the tiny set that can register a DC"}
    # 2. the rogue DC registered. does the directory accept its replication?
    if known_peers_only:
        return {"registered": True, "landed": False, "seen": True,
                "note": "the rogue DC's replication was refused: it is not a known DC"}
    # 3. the change lands by replication. is it reconciled against the log?
    if reconcile:
        return {"registered": True, "landed": True, "seen": True,
                "note": "the change landed, but reconciliation flagged a change with no log"}
    return {"registered": True, "landed": True, "seen": False,
            "note": "the change landed silently: no peer check, no reconciliation"}


def main():
    out = ["The computer that said it was a domain controller", "=" * 49, "",
           "An attacker with a stolen privileged account tries for a rogue DC.", ""]
    setups = [
        ("Broad DC rights, any peer, no reconciliation", dict(dc_rights_tiered=False, known_peers_only=False, reconcile=False)),
        ("DC-registration rights tiered", dict(dc_rights_tiered=True, known_peers_only=False, reconcile=False)),
        ("Replication accepted from known DCs only", dict(dc_rights_tiered=False, known_peers_only=True, reconcile=False)),
        ("Change lands, but state is reconciled against the log", dict(dc_rights_tiered=False, known_peers_only=False, reconcile=True)),
    ]
    for label, kw in setups:
        r = run(**kw)
        out.append(label + ":")
        out.append(f"    registered a rogue DC: {'yes' if r['registered'] else 'no'}, change landed: {'yes' if r['landed'] else 'no'}, seen: {'yes' if r['seen'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'SILENT AD CHANGE' if (r['landed'] and not r['seen']) else 'blocked or seen'}")
        out.append("")
    out += ["Reading it", "-" * 49,
            "Tiered DC-registration rights stop the rogue DC being stood up.",
            "Accepting replication only from known DCs refuses its push. Reconciling",
            "state against the log sees a landed change. Only broad rights with no",
            "peer check and no reconciliation give a change that lands unseen."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
