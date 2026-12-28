#!/usr/bin/env python3
"""A sell-out faster than humans can click is a bot, and it leaves a shape. This
reads the purchases seen (each with the milliseconds from cart to checkout and
the source network), a human floor in milliseconds, and any resale sightings of
your inventory. It flags a purchase completed faster than a human can (sorted
first), multiple purchases from one shared network, and your inventory appearing
on a resale site. It reads JSON and changes nothing.

  purchase_velocity_hunt.py events.json

Input: {"human_floor_ms": 2000,
        "purchases": [{"cart_to_checkout_ms": 120, "source": "203.0.113.0/24"}],
        "resale_sightings": [{"item": "TKT-1"}]}
"""
import argparse, json
from collections import Counter

FAST = "faster than a human can"


def look(data):
    floor = data.get("human_floor_ms", 2000)
    hits = []
    for p in data.get("purchases", []):
        ms = p.get("cart_to_checkout_ms")
        if ms is not None and ms < floor:
            hits.append({"reason": f"a purchase completed in {ms}ms, {FAST}", "rank": 0})
    srcs = Counter(p.get("source") for p in data.get("purchases", []) if p.get("source"))
    for src, n in srcs.items():
        if n > 1:
            hits.append({"reason": f"{n} purchases from one shared network ({src})", "rank": 1})
    for r in data.get("resale_sightings", []):
        hits.append({"reason": f"your inventory ({r.get('item','?')}) appeared on a resale site", "rank": 1})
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
        print("   every purchase took human time, from varied networks, and no inventory surfaced for resale")


if __name__ == "__main__":
    main()
