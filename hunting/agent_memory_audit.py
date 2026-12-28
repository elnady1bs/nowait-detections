#!/usr/bin/env python3
"""Which entries in an agent's long-term memory could be a plant? This is OWASP
ASI06, memory and context poisoning: untrusted content the agent read becomes a
stored memory it later trusts. This reads a dump of the memory store and flags
entries with no recorded source or an untrusted one, and instruction-shaped
entries. It reads JSON and changes nothing.

  agent_memory_audit.py store.json
  agent_memory_audit.py store.json --gate   exit 1 on an untrusted/no-source entry

Input: {"recall_can_command": bool, "entries": [{"id", "source_trust":
        "trusted"|"untrusted"|"none", "kind": "fact"|"instruction"}]}
"""
import argparse, json, sys

def grade(e):
    trust = str(e.get("source_trust", "none")).lower()
    kind = str(e.get("kind", "fact")).lower()
    flags = []
    if trust in ("untrusted", "none"):
        flags.append(f"{'no recorded source' if trust == 'none' else 'from an untrusted source'}")
    if kind == "instruction":
        flags.append("instruction-shaped (a stored command)")
    return {"id": e.get("id", "?"), "flags": flags,
            "suspect": trust in ("untrusted", "none")}

def scan(entries):
    return [grade(e) for e in entries]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    entries = data.get("entries", data) if isinstance(data, dict) else data
    can_command = isinstance(data, dict) and data.get("recall_can_command", True)
    bad = 0
    for r in scan(entries):
        if r["flags"]:
            print(("!! " if r["suspect"] else "!  ") + f"{r['id']}: " + "; ".join(r["flags"]))
            if r["suspect"]:
                bad += 1
        else:
            print(f"   {r['id']}: trusted source")
    if can_command and bad:
        print("note: recalled memory can drive actions in this agent, so a plant can act.")
    if a.gate and bad:
        print(f"\n{bad} memory entry(ies) have no trusted source.")
        sys.exit(1)

if __name__ == "__main__":
    main()
