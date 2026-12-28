#!/usr/bin/env python3
"""The forged package looks ordinary, so detect the events around it. This reads
a build's resolved dependencies and install-step network events against an
allow-list of approved packages, and flags: a dependency not on the allow-list,
a dependency whose name is a near-miss (one edit away) of an approved one, and an
outbound network call from an install step. The confusable near-miss sorts first,
because it is the forged name reaching the tree. It reads JSON and changes
nothing.

  new_package_hunt.py events.json

Input: {"allow": ["express","lodash","internal-utils"],
        "dependencies": ["express","expresss","left-pad"],
        "install_network": [{"host":"evil.example","step":"postinstall"}]}
"""
import argparse, json

NEAR = "looks like"


def _edit1(a, b):
    # True if a and b differ by a single insert/delete/substitution (bounded, cheap)
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    short, lng = (a, b) if la < lb else (b, a)
    i = j = diff = 0
    while i < len(short) and j < len(lng):
        if short[i] == lng[j]:
            i += 1; j += 1
        else:
            diff += 1; j += 1
            if diff > 1:
                return False
    return True


def look(data):
    allow = set(data.get("allow", []))
    hits = []
    for d in data.get("dependencies", []):
        if d in allow:
            continue
        near = next((a for a in allow if _edit1(d, a)), None)
        if near:
            hits.append({"reason": f"dependency {d} {NEAR} approved package {near}: a confusable name", "rank": 0})
        else:
            hits.append({"reason": f"dependency {d} is not on the allow-list", "rank": 1})
    for e in data.get("install_network", []):
        hits.append({"reason": f"an install step ({e.get('step','?')}) reached {e.get('host','?')} over the network", "rank": 1})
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
        print("   every dependency is on the allow-list and no install step reached the network")


if __name__ == "__main__":
    main()
