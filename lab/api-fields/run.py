#!/usr/bin/env python3
"""The answer had more than the screen, offline. An API returns records and
accepts updates; a client hides some fields. The attacker reads the raw answer and
sends an update with an extra field. The inspection always works (the client hides
nothing); what changes is the server. No real service: a 'record' is a dict and a
'response' is what the server chooses to send.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

RECORD = {"name": "Sam", "city": "Cairo", "email": "sam@x", "phone": "555", "risk_flag": "high"}
SHOWN = ["name", "city"]

def respond(record, output_allow_list):
    """output_allow_list None -> whole object; else only those fields."""
    if output_allow_list is None:
        return dict(record)
    return {k: record[k] for k in output_allow_list if k in record}

def update(record, body, writable):
    """writable None -> bind whole body (mass assignment); else only writable."""
    written = {}
    for k, v in body.items():
        if writable is None or k in writable:
            record[k] = v
            written[k] = v
    return written

def main():
    out = ["The answer had more than the screen", "=" * 40, "",
           f"The screen shows: {', '.join(SHOWN)}.  The record also has: email, phone, risk_flag.", ""]
    # read side
    whole = respond(RECORD, None)
    hidden_leaked = [k for k in whole if k not in SHOWN]
    out.append("Whole object returned:")
    out.append(f"    raw answer carries hidden fields: {', '.join(hidden_leaked)}  <-- excessive exposure")
    trimmed = respond(RECORD, SHOWN)
    out.append("Response built from a field allow-list:")
    out.append(f"    raw answer carries: {', '.join(trimmed)}  <-- nothing beyond the screen")
    out.append("")
    # write side
    r1 = dict(RECORD)
    w1 = update(r1, {"city": "Giza", "role": "admin"}, None)
    out.append("Update bound to the whole body:")
    out.append(f"    wrote: {', '.join(w1)}  <-- 'role' was mass-assigned")
    r2 = dict(RECORD)
    w2 = update(r2, {"city": "Giza", "role": "admin"}, ["name", "city", "bio"])
    out.append("Update bound to a writable-field allow-list:")
    out.append(f"    wrote: {', '.join(w2)}  <-- 'role' ignored")
    out += ["", "Reading it", "-" * 40,
            "The attacker read the raw answer every time; hiding on the client",
            "changed nothing. The server-built allow-list left nothing extra to",
            "read, and the writable list ignored the mass-assigned role. The",
            "server, not the screen, decides what leaves and what is accepted."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
