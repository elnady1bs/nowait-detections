#!/usr/bin/env python3
"""The Teams message from 'IT', offline. An attacker messages a user posing as the
help desk and tries two payoffs: an MFA prompt to approve, and a remote-access
tool to install. What changes across setups is whether external messaging is
restricted (the lure reaches or not), whether MFA is phishing-resistant (the
prompt can be approved or not), and whether remote tools are blocked (the tool
installs or not). No real user: the message reaches or not, and each payoff lands
or not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def run(external_restricted, phish_resistant_mfa, block_remote_tools):
    reached = not external_restricted
    mfa_approved = reached and not phish_resistant_mfa
    tool_installed = reached and not block_remote_tools
    breached = mfa_approved or tool_installed
    if not reached:
        note = "external messaging restricted: the lure never reached the user"
    elif not breached:
        note = "the lure reached the user, but neither payoff could land"
    else:
        got = []
        if mfa_approved:
            got.append("approved MFA prompt")
        if tool_installed:
            got.append("installed remote tool")
        note = "the user was reached and " + " and ".join(got)
    return {"reached": reached, "mfa_approved": mfa_approved, "tool_installed": tool_installed,
            "breached": breached, "note": note}


def main():
    out = ["The Teams message from 'IT'", "=" * 27, "",
           "An attacker poses as the help desk and tries an MFA prompt and a remote tool.", ""]
    setups = [
        ("Open external messaging, approvable MFA, tools allowed", dict(external_restricted=False, phish_resistant_mfa=False, block_remote_tools=False)),
        ("External messaging restricted", dict(external_restricted=True, phish_resistant_mfa=False, block_remote_tools=False)),
        ("Lure reaches, but phishing-resistant MFA (tool still allowed)", dict(external_restricted=False, phish_resistant_mfa=True, block_remote_tools=False)),
        ("Lure reaches, but MFA hardened and remote tools blocked", dict(external_restricted=False, phish_resistant_mfa=True, block_remote_tools=True)),
    ]
    for label, kw in setups:
        r = run(**kw)
        out.append(label + ":")
        out.append(f"    reached: {'yes' if r['reached'] else 'no'}, MFA approved: {'yes' if r['mfa_approved'] else 'no'}, tool installed: {'yes' if r['tool_installed'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'ATTACKER IN' if r['breached'] else 'blocked'}")
        out.append("")
    out += ["Reading it", "-" * 27,
            "Restricting external messaging stops the lure reaching the user.",
            "Once it reaches, each payoff is its own door: phishing-resistant MFA",
            "shuts the prompt, blocking remote tools shuts the install. Closing one",
            "is not enough; the attacker takes the other. Both must be closed."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
