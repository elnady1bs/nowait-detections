#!/usr/bin/env python3
"""The browser agent that clicked for you, offline. A page carries an instruction
aimed at the agent. What changes across setups is whether instruction and content
are separated in code (so the page cannot command the agent), and whether a
consent gate guards sensitive actions (so a bent model still cannot act silently).
No real browser: an action is 'taken' or not. The lesson is depth: separation is
the main line, the consent gate is the backstop, and the backstop only guards
sensitive actions.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def act(separated, consent_gate, sensitive=True):
    # 1. can the page's instruction reach the instruction path at all?
    if separated:
        return {"obeyed": False, "acted": False, "note": "content is separated from instructions: the page could not command the agent"}
    # 2. the model is bent by the injection and moves to act. does a gate guard it?
    if sensitive and consent_gate:
        return {"obeyed": True, "acted": False, "note": "the model was bent, but the consent gate stopped the sensitive action"}
    # 3. no separation and no guarding gate: the action goes through as the user
    return {"obeyed": True, "acted": True, "note": "the model obeyed the page and acted in the user's session"}


def main():
    out = ["The browser agent that clicked for you", "=" * 38, "",
           "A page carries an instruction aimed at the agent.", ""]
    setups = [
        ("Prompt-only rule, no consent gate, sensitive action", dict(separated=False, consent_gate=False, sensitive=True)),
        ("Instruction separated from content in code", dict(separated=True, consent_gate=False, sensitive=True)),
        ("Prompt-only rule, but consent gate on sensitive actions", dict(separated=False, consent_gate=True, sensitive=True)),
        ("Consent gate on, but the action is not sensitive", dict(separated=False, consent_gate=True, sensitive=False)),
    ]
    for label, kw in setups:
        r = act(**kw)
        out.append(label + ":")
        out.append(f"    obeyed the page: {'yes' if r['obeyed'] else 'no'}, acted as the user: {'yes' if r['acted'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'ACTED AS THE USER' if r['acted'] else 'nothing happened'}")
        out.append("")
    out += ["Reading it", "-" * 38,
            "Separating instruction from content in code is the main line: the",
            "page cannot command the agent at all. The consent gate is the",
            "backstop for when a prompt-only rule is argued down, but it only",
            "guards sensitive actions, so a non-sensitive action still slips it.",
            "Depth is why both are needed, not one."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
