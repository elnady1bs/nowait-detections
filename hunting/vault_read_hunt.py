#!/usr/bin/env python3
"""A VM reading secrets is normal; a VM reading new ones, or many, is the raid.
This reads a per-identity baseline (the secrets each identity normally reads and
its normal count), the vault reads seen, and the callers that legitimately reach
the metadata address. It flags a read of a secret outside an identity's normal
set (the raid reaching for something new, sorted first), an identity reading more
than its normal count (the burst), and a metadata call from a caller that should
not make one (the token-theft step). It reads JSON and changes nothing.

  vault_read_hunt.py events.json

Input: {"baseline": {"web-vm": {"secrets": ["db-pass"], "max": 3}},
        "reads": [{"identity": "web-vm", "secret": "stripe-key"}],
        "metadata_expected": ["app-sdk"],
        "metadata_calls": [{"identity": "web-vm", "caller": "link-preview"}]}
"""
import argparse, json
from collections import defaultdict

NEW = "outside its normal set"


def look(data):
    baseline = data.get("baseline", {})
    hits = []
    counts = defaultdict(int)
    for r in data.get("reads", []):
        ident, secret = r.get("identity", "?"), r.get("secret", "?")
        counts[ident] += 1
        normal = set(baseline.get(ident, {}).get("secrets", []))
        if secret not in normal:
            hits.append({"reason": f"{ident} read secret {secret}, {NEW}", "rank": 0})
    for ident, n in counts.items():
        mx = baseline.get(ident, {}).get("max")
        if mx is not None and n > mx:
            hits.append({"reason": f"{ident} read {n} secrets, above its normal {mx}", "rank": 1})
    expected = set(data.get("metadata_expected", []))
    for m in data.get("metadata_calls", []):
        if m.get("caller") not in expected:
            hits.append({"reason": f"a metadata call from {m.get('caller','?')}, which should not reach it", "rank": 1})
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
        print("   every read is a normal secret for its identity, no bursts, and no unexpected metadata calls")


if __name__ == "__main__":
    main()
