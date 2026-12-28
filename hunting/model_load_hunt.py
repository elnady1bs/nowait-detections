#!/usr/bin/env python3
"""A genuine weights load reads a file and uses the GPU; it never spawns a
process or opens a socket. This reads the model loads seen, each marked with
whether it spawned a child process or made a network call and whether its source
was verified, and flags a load that spawned a process or connected (the payload
running, sorted first) and a load from an unverified source (the poisoned file
getting in). It reads JSON and changes nothing.

  model_load_hunt.py events.json

Input: {"loads": [{"model": "hub/x", "spawned": true, "network": false,
                   "source_verified": false}]}
"""
import argparse, json

RAN = "spawned a process or opened a connection"


def look(data):
    hits = []
    for e in data.get("loads", []):
        name = e.get("model", "?")
        if e.get("spawned", False) or e.get("network", False):
            hits.append({"reason": f"loading {name} {RAN}", "rank": 0})
    for e in data.get("loads", []):
        if e.get("source_verified") is False:
            hits.append({"reason": f"{e.get('model','?')} loaded from an unverified source", "rank": 1})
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
        print("   every load read weights only, with no spawned process, and came from a verified source")


if __name__ == "__main__":
    main()
