#!/usr/bin/env python3
"""Is the relay chain running? Two steps are loud: a host answering broadcast name
lookups for names it does not own (the poisoning), and a replication (DCSync)
request from a host that is not a domain controller (the finale). This reads
network and directory events and flags both. It reads JSON and changes nothing.

  dcsync_hunt.py events.json

Input: a list of events, each {"type":"name_answer"|"replication", "source",
       "is_dc": bool, "owns_name": bool}.
"""
import argparse, json, sys

def look(events):
    hits = []
    for e in events:
        t = str(e.get("type", "")).lower()
        src = str(e.get("source", "?"))
        if t == "name_answer" and not e.get("owns_name", True):
            hits.append({"source": src, "reason": "answered a name lookup for a name it does not own (poisoning)"})
        if t == "replication" and not e.get("is_dc", True):
            hits.append({"source": src, "reason": "replication (DCSync) request from a host that is not a domain controller"})
    # DCSync first: it is the loudest and means the domain is being dumped
    hits.sort(key=lambda h: 0 if "DCSync" in h["reason"] else 1)
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    hits = look(events)
    for h in hits:
        print(("!! " if "DCSync" in h["reason"] else "! ") + f"{h['source']}: {h['reason']}")
    if not hits:
        print("  no poisoning or non-DC replication in these events")
    sys.exit(1 if any("DCSync" in h["reason"] for h in hits) else (1 if hits else 0))

if __name__ == "__main__":
    main()
