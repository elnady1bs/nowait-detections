#!/usr/bin/env python3
"""Did we accept a token we never really checked? This reads a gateway or API log
of presented tokens, each with the algorithm it carried and whether the signature
was verified, and flags any that were accepted with alg none, with an unexpected
algorithm, or without a verify pass. It reads text and changes nothing.

  forged_token_in_logs.py api.log --expect RS256

Each line is JSON:
  {"ts":"...","alg":"none","verified":false,"accepted":true,"sub":"...","path":"..."}
"""
import argparse, json, sys

def look(lines, expect):
    hits = []
    for n, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if not e.get("accepted"):
            continue
        alg = str(e.get("alg", "")).lower()
        why = None
        if alg == "none":
            why = "accepted with alg none"
        elif not e.get("verified", False):
            why = "accepted without a verified signature"
        elif expect and e.get("alg") and e.get("alg") != expect:
            why = f"accepted with {e.get('alg')}, expected {expect}"
        if why:
            hits.append({"line": n, "sub": e.get("sub", "?"), "path": e.get("path", "?"), "why": why})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--expect", default="RS256")
    a = ap.parse_args()
    hits = look(open(a.log, encoding="utf-8", errors="replace"), a.expect)
    for h in hits:
        print(f"! line {h['line']}: {h['sub']} at {h['path']} — {h['why']}")
    if not hits:
        print("No accepted token failed the checks in this log.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
