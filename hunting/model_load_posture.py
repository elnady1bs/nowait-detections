#!/usr/bin/env python3
"""Does loading a model run code on your boxes? Many model formats (pickle,
PyTorch .pt, joblib, old Keras) execute code when deserialized, so loading an
untrusted model is running an untrusted program. This reads a description of the
model-load setup and flags the gaps: loading an executing format instead of a
non-executing one, no sandbox for untrusted or executing loads, no provenance
verification (signature and pinned hash), and no alert on a load that spawns a
process. The executing-format gap sorts first: it is the code path itself. It
reads JSON and changes nothing.

  model_load_posture.py setup.json
  model_load_posture.py setup.json --gate   exit 1 if loading a model can run code

Input: {"loads_executing_format": bool, "sandbox_untrusted": bool,
        "provenance_verified": bool, "alert_on_load_spawn": bool}
"""
import argparse, json, sys

EXEC = "runs code on load"


def scan(c):
    flags = []
    if c.get("loads_executing_format", False):
        flags.append(f"models load in an executing format: a model file {EXEC}")
    if not c.get("sandbox_untrusted", False):
        flags.append("untrusted or executing models are not loaded in a sandbox: code runs with the box's access")
    if not c.get("provenance_verified", False):
        flags.append("models are not verified by signature and pinned hash: a poisoned model is not kept out")
    if not c.get("alert_on_load_spawn", False):
        flags.append("no alert when a load spawns a process: an executing model is not seen")
    flags.sort(key=lambda f: 0 if EXEC in f else 1)
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    c = json.load(open(a.file, encoding="utf-8"))
    flags = scan(c)
    for f in flags:
        print(("!! " if EXEC in f else "!  ") + f)
    if not flags:
        print("   non-executing format, untrusted loads sandboxed, provenance verified, loads alerted on spawn")
    if a.gate and flags:
        print(f"\n{len(flags)} model-load gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
