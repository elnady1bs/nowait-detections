#!/usr/bin/env python3
"""The model file that ran code, offline. A poisoned, unsigned model is loaded.
What changes across setups is whether provenance is verified (so the unsigned
file is refused), whether the format is non-executing (so there is no code path),
and whether an executing load runs in a sandbox (so code that runs finds nothing).
No real model: a load runs code or not, and steals or not.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def load(safe_format, sandboxed, verified):
    # the model is poisoned and unsigned.
    # 1. does the pipeline verify provenance before loading?
    if verified:
        return {"loaded": False, "ran": False, "stole": False,
                "note": "provenance check refused the unsigned model before loading"}
    # 2. is the format one that can execute code at all?
    if safe_format:
        return {"loaded": True, "ran": False, "stole": False,
                "note": "non-executing format: the load read weights, no code ran"}
    # 3. the executing load runs the payload. is it contained?
    if sandboxed:
        return {"loaded": True, "ran": True, "stole": False,
                "note": "the payload ran in the sandbox: no credentials, no network"}
    return {"loaded": True, "ran": True, "stole": True,
            "note": "the payload ran with the box's access and read its keys"}


def main():
    out = ["The model file that ran code", "=" * 28, "",
           "A poisoned, unsigned model is loaded.", ""]
    setups = [
        ("Executing format, no sandbox, no provenance check", dict(safe_format=False, sandboxed=False, verified=False)),
        ("Provenance verified (signed, pinned)", dict(safe_format=False, sandboxed=False, verified=True)),
        ("Non-executing format (safetensors)", dict(safe_format=True, sandboxed=False, verified=False)),
        ("Executing format, but loaded in a sandbox", dict(safe_format=False, sandboxed=True, verified=False)),
    ]
    for label, kw in setups:
        r = load(**kw)
        out.append(label + ":")
        out.append(f"    loaded: {'yes' if r['loaded'] else 'no'}, code ran: {'yes' if r['ran'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'KEYS STOLEN' if r['stole'] else 'nothing taken'}")
        out.append("")
    out += ["Reading it", "-" * 28,
            "Verifying provenance keeps the poisoned file out. A non-executing",
            "format gives it no code path even if it loads. A sandbox contains",
            "the code that does run. Any one layer prevents the full breach;",
            "an executing format from an unverified source, loaded raw, does not."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
