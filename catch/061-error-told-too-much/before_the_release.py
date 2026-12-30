#!/usr/bin/env python3
"""A test for the pipeline: asks your own service for things that break, and stops the release when an answer shows a file and a line.

  python3 before_the_release.py https://test.shop.example "/price?amount=ten" /table

Ask only a service of your own. Exit code 1: an answer told too much. It looks at every answer, also at one with the code 200."""
import re, sys, urllib.error, urllib.request
SHAPE = re.compile(r'File "[^"]+", line \d+|\bat [\w.$<>]+\([\w$]+\.\w+:\d+\)|[\w/\\.-]+\.(?:js|ts|php|rb|go|cs):(?:line )?\d+')


def look(base, paths):
    bad = []
    for p in paths:
        try: r = urllib.request.urlopen(base + p, timeout=10)
        except urllib.error.HTTPError as e: r = e
        with r: m = SHAPE.search(r.read().decode(errors="replace")); bad += [(p, r.status, m[0])] if m else []
    return bad


if __name__ == "__main__":
    found = look(sys.argv[1].rstrip("/"), sys.argv[2:])
    for p, code, text in found: print(f"{p} ({code}): {text}")
    sys.exit(bool(found) or len(sys.argv) < 3)
