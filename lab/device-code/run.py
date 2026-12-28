#!/usr/bin/env python3
"""The code from the meeting room screen, offline. An attacker starts a device
code flow and sends the code; a user enters it and authenticates. The user always
authenticates (and passes MFA); what changes is the tenant setting. We run four
settings and see how far the attacker gets. No real Entra: a 'token' is a flag,
and settings are a small policy.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

def attempt(flow_blocked, trusted_only, entry_country, trusted_countries, short_tokens):
    """Returns what the attacker achieved."""
    if flow_blocked:
        return {"started": False, "token": False, "note": "attacker could not start the flow: nothing to phish"}
    # attacker can start the flow and send the code; the user authenticates
    if trusted_only and entry_country not in trusted_countries:
        return {"started": True, "token": False, "note": "code entered from outside the trusted set: refused"}
    # token is issued to the attacker
    window = "revoked quickly (CAE)" if short_tokens else "valid until expiry"
    return {"started": True, "token": True, "window": window,
            "note": "attacker received tokens; " + window}

def main():
    out = ["The code from the meeting room screen", "=" * 40, "",
           "The user always authenticates and passes MFA. Only the tenant setting changes.", ""]
    setups = [
        ("Device code flow open to all", dict(flow_blocked=False, trusted_only=False, entry_country="RU", trusted_countries=["US"], short_tokens=False)),
        ("Blocked by Conditional Access", dict(flow_blocked=True, trusted_only=False, entry_country="RU", trusted_countries=["US"], short_tokens=False)),
        ("Allowed only from trusted locations, code entered from outside", dict(flow_blocked=False, trusted_only=True, entry_country="RU", trusted_countries=["US"], short_tokens=False)),
        ("Open, but short tokens with continuous access evaluation", dict(flow_blocked=False, trusted_only=False, entry_country="RU", trusted_countries=["US"], short_tokens=True)),
    ]
    for label, kw in setups:
        r = attempt(**kw)
        out.append(label + ":")
        out.append(f"    flow started: {'yes' if r['started'] else 'no'}, attacker got a token: {'yes' if r['token'] else 'no'}  <-- {r['note']}")
        verdict = ("TAKEOVER" if r["token"] and not kw["short_tokens"]
                   else "window limited" if r["token"] else "blocked")
        out.append(f"    -> {verdict}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "The user passed MFA every time; it never helped, because the token",
            "is issued after they sign in. Blocking the flow stopped the attack",
            "before any user was involved. Trusted-locations refused an outside",
            "entry. Short tokens only shrank the window. Block the flow first."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
