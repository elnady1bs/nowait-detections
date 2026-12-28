#!/usr/bin/env python3
"""You have a list of your domain controllers; anything else replicating is not
one. This reads the known-DC list, the replication events seen (each with its
source machine), and privileged directory changes (each marked whether the
change-tool log has a record of it). It flags replication from a machine not on
the known-DC list (the rogue DC, sorted first) and a privileged change with no
matching log record (a change that skipped the tools). It reads JSON and changes
nothing.

  rogue_dc_hunt.py events.json

Input: {"known_dcs": ["DC01", "DC02"],
        "replication": [{"source": "WS-7"}],
        "priv_changes": [{"what": "added to Domain Admins", "logged": false}]}
"""
import argparse, json

ROGUE = "not a known domain controller"


def look(data):
    known = set(data.get("known_dcs", []))
    hits = []
    for r in data.get("replication", []):
        src = r.get("source", "?")
        if src not in known:
            hits.append({"reason": f"replication from {src}, {ROGUE}", "rank": 0})
    for ch in data.get("priv_changes", []):
        if ch.get("logged") is False:
            hits.append({"reason": f"a privileged change ({ch.get('what','?')}) with no change-log record", "rank": 1})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data)
    for h in hits:
        print(f"!! {h['reason']}")
    if not hits:
        print("   every replication came from a known DC and every privileged change has a log record")


if __name__ == "__main__":
    main()
