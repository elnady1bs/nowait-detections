#!/usr/bin/env python3
"""Does our queue believe every message? A message queue is a boundary, and a
consumer that acts on any message without checking the producer is an open one.
This reads a description of the broker and its consumers and flags the gaps: a
broker that accepts anonymous producers, a consumer that checks only the message
shape (not the producer's authorization), and actions taken without recording
the producer. A shape-only consumer on a privileged action sorts first. It reads
JSON and changes nothing.

  queue_trust_posture.py queue.json
  queue_trust_posture.py queue.json --gate   exit 1 if a forged message could be obeyed

Input: {"broker_requires_producer_auth": bool,
        "consumers": [{"name","privileged": bool,"checks": "shape"|"producer","records_producer": bool}]}
"""
import argparse, json, sys

OBEY = "acts on shape alone"


def scan(data):
    flags = []
    for c in data.get("consumers", []):
        name = c.get("name", "?")
        if c.get("checks") != "producer":
            where = " on a privileged action" if c.get("privileged") else ""
            flags.append(f"consumer {name} {OBEY}{where}: a forged message is obeyed")
        if not c.get("records_producer", False):
            flags.append(f"consumer {name} does not record the producer: a forgery is invisible after the fact")
    if not data.get("broker_requires_producer_auth", False):
        flags.append("the broker accepts anonymous producers: anyone reachable can publish")
    # a shape-only consumer on a privileged action is the sharpest; order by that
    flags.sort(key=lambda f: 0 if (OBEY in f and "privileged action" in f) else (1 if OBEY in f else 2))
    return flags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    flags = scan(data)
    for f in flags:
        print(("!! " if OBEY in f else "!  ") + f)
    if not flags:
        print("   the broker authenticates producers and every consumer authorizes the action and records the producer")
    if a.gate and flags:
        print(f"\n{len(flags)} queue-trust gap(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
