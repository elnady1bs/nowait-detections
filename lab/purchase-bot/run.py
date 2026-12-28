#!/usr/bin/env python3
"""The bot that bought every ticket, offline. A scalper drives the purchase flow
at machine speed from many accounts. What changes across setups is whether bot
defense and limits sit on the API (not just the page), whether the server caps
per-customer purchases, and whether mass signups are stopped. No real store: the
whole inventory is harvested or it is not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def run(controls_on_api, server_side_cap, mass_signup_stopped):
    # 1. can the bot hammer the purchase API directly at machine speed?
    if controls_on_api:
        return {"reached": False, "harvested": False,
                "note": "bot defense on the API challenged the direct calls"}
    # 2. the bot reaches the flow. does the per-customer cap, plus limited accounts, bound the take?
    if server_side_cap and mass_signup_stopped:
        return {"reached": True, "harvested": False,
                "note": "reached the API, but the per-customer cap and limited accounts bounded the take"}
    if server_side_cap:
        return {"reached": True, "harvested": True,
                "note": "the per-customer cap held per account, but the account army spread across it"}
    return {"reached": True, "harvested": True,
            "note": "no per-customer cap: one operation took the whole inventory"}


def main():
    out = ["The bot that bought every ticket", "=" * 32, "",
           "A scalper drives the purchase flow at machine speed from many accounts.", ""]
    setups = [
        ("Controls only on the page, no cap, mass signup open", dict(controls_on_api=False, server_side_cap=False, mass_signup_stopped=False)),
        ("Bot defense and limits on the API", dict(controls_on_api=True, server_side_cap=False, mass_signup_stopped=False)),
        ("Per-customer cap, but mass signup still open", dict(controls_on_api=False, server_side_cap=True, mass_signup_stopped=False)),
        ("Per-customer cap and mass signup stopped", dict(controls_on_api=False, server_side_cap=True, mass_signup_stopped=True)),
    ]
    for label, kw in setups:
        r = run(**kw)
        out.append(label + ":")
        out.append(f"    reached the API: {'yes' if r['reached'] else 'no'}, whole inventory harvested: {'yes' if r['harvested'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'SCALPER TOOK THE SALE' if r['harvested'] else 'bounded or blocked'}")
        out.append("")
    out += ["Reading it", "-" * 32,
            "Controls on the API stop the machine-speed buying the page could not.",
            "A per-customer cap alone is not enough: an account army spreads across",
            "it, so the cap only bounds the take once mass signup is also stopped.",
            "No single layer wins; together they make harvesting the sale too costly."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
