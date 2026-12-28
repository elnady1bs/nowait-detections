#!/usr/bin/env python3
"""Does any of our APIs let the token decide how it is verified? A JWT's header
names its own algorithm, so a verifier that reads that header, or that decodes
without checking the signature, lets whoever made the token choose the check.
This reads a description of your token verifiers and flags the unsafe ones. It
reads JSON and changes nothing.

  jwt_verifier_audit.py verifiers.json
  jwt_verifier_audit.py verifiers.json --gate     exit 1 on any unsafe verifier

Each verifier:
  {"name":"orders-api","verifies":true,"algorithms":["RS256"],
   "accept_none":false,"alg_from_header":false,"key_serves":["RS256"]}

The safe shape: it verifies, it pins the algorithm itself (not from the header),
it never accepts none, and a key serves one algorithm.
"""
import argparse, json, sys

def grade(v):
    flags = []
    if not v.get("verifies", True):
        flags.append("decodes without verifying the signature")
    if v.get("accept_none"):
        flags.append("accepts alg none")
    if v.get("alg_from_header"):
        flags.append("takes the algorithm from the token header")
    algs = v.get("algorithms") or []
    if v.get("verifies", True) and not algs and not v.get("alg_from_header"):
        flags.append("pins no algorithm allow-list")
    if len(set(v.get("key_serves") or [])) > 1:
        flags.append("one key serves more than one algorithm (confusion risk)")
    return {"name": v.get("name", "?"), "flags": flags}

def scan(verifiers):
    return [grade(v) for v in verifiers]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    verifiers = data.get("verifiers", data) if isinstance(data, dict) else data
    rows = scan(verifiers)
    bad = 0
    for r in rows:
        if r["flags"]:
            for f in r["flags"]:
                print(f"! {r['name']}: {f}")
            bad += 1
        else:
            print(f"  {r['name']}: pins the algorithm and verifies")
    if a.gate and bad:
        print(f"\n{bad} verifier(s) let the token choose the check.")
        sys.exit(1)

if __name__ == "__main__":
    main()
