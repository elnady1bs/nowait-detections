#!/usr/bin/env python3
"""The signed digest and the running digest are two values; the attack is when
they differ. This reads each workload's signed digest (from a signing record the
registry cannot write) and the digest actually running, plus registry events and
who pushed. It flags a workload whose running digest is not the signed one (the
swapped image running, sorted first), a tag move or push-over event, and a push
by an identity that is not an expected pusher. It reads JSON and changes nothing.

  image_digest_hunt.py events.json

Input: {"workloads": [{"name": "app", "signed_digest": "sha256:a", "running_digest": "sha256:b"}],
        "registry_events": [{"type": "tag_move", "ref": "app:v1.4"}],
        "expected_pushers": ["ci-build"],
        "pushes": [{"by": "leaked-token", "ref": "app:v1.4"}]}
"""
import argparse, json

SWAP = "not the signed digest"
MOVE = {"tag_move", "push_over"}


def look(data):
    hits = []
    for w in data.get("workloads", []):
        if w.get("signed_digest") and w.get("running_digest") and w["signed_digest"] != w["running_digest"]:
            hits.append({"reason": f"{w.get('name','?')} is running {w['running_digest']}, {SWAP} {w['signed_digest']}", "rank": 0})
    for e in data.get("registry_events", []):
        if e.get("type") in MOVE:
            hits.append({"reason": f"a registry {e.get('type')} on {e.get('ref','?')}", "rank": 1})
    expected = set(data.get("expected_pushers", []))
    for p in data.get("pushes", []):
        if p.get("by") not in expected:
            hits.append({"reason": f"a push to {p.get('ref','?')} by {p.get('by','?')}, not an expected pusher", "rank": 1})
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
        print("   every running digest matches its signed digest, no tag moves, and every push was expected")


if __name__ == "__main__":
    main()
