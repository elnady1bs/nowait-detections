#!/usr/bin/env python3
"""Is someone harvesting full objects or mass-assigning fields? The calls are all
valid, so we watch their shape: one caller reading many records' full objects in a
short span, and a write that sets a field the form never offers. This reads an API
access log and flags both. It reads JSON and changes nothing.

  api_harvest_hunt.py access.json --pull 20
  api_harvest_hunt.py access.json

Input: a list of calls, each {"caller","action":"read"|"write","object_id",
       "extra_fields": [...]}. extra_fields are properties beyond the form.
"""
import argparse, json, sys

PULL = 20  # distinct objects one caller reads = a likely harvest

def look(calls, pull=PULL):
    by_caller = {}
    for c in calls:
        by_caller.setdefault(str(c.get("caller", "?")), []).append(c)
    hits = []
    for caller, cs in by_caller.items():
        read_ids = {str(c.get("object_id")) for c in cs if str(c.get("action", "")).lower() == "read"}
        overwrites = [c for c in cs if str(c.get("action", "")).lower() == "write" and c.get("extra_fields")]
        reasons = []
        if len(read_ids) >= pull:
            reasons.append(f"read {len(read_ids)} distinct records' full objects")
        if overwrites:
            fields = sorted({f for c in overwrites for f in c.get("extra_fields", [])})
            reasons.append(f"set field(s) the form never offers: {', '.join(fields)}")
        if reasons:
            hits.append({"caller": caller, "reasons": reasons,
                         "reads": len(read_ids), "overwrites": len(overwrites)})
    hits.sort(key=lambda h: (-h["overwrites"], -h["reads"]))
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--pull", type=int, default=PULL)
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    calls = data.get("calls", data) if isinstance(data, dict) else data
    hits = look(calls, a.pull)
    for h in hits:
        print(f"! {h['caller']}: " + "; ".join(h["reasons"]))
    if not hits:
        print("  no harvest or mass-assignment pattern in this log")
    sys.exit(1 if any(h["overwrites"] for h in hits) else 0)

if __name__ == "__main__":
    main()
