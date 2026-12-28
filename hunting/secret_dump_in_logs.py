#!/usr/bin/env python3
"""Did a workflow print its secrets into the log? The real compromise dumped the
runner's memory as a double-encoded base64 blob in the build log, where on a public
repo anyone could read it. This reads a workflow log and flags a long base64 string
that decodes to more base64, which is the signature that something was hidden in
plain sight. It reads text and decodes nothing sensitive of its own.

  secret_dump_in_logs.py run.log

A normal log has short base64 here and there. A dump is one long blob that peels
back to another base64 layer; that double encoding is how the payload hid the
secrets from a glance while keeping them readable to whoever took them.
"""
import argparse, base64, re, sys

B64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")

def _is_mostly_b64(data: bytes) -> bool:
    try:
        t = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    return len(t) >= 40 and len(re.findall(r"[A-Za-z0-9+/=]", t)) / len(t) > 0.95

def look(text):
    hits = []
    for m in B64.finditer(text):
        blob = m.group(0)
        try:
            once = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except Exception:
            continue
        if _is_mostly_b64(once):
            # a second layer of base64: the double-encoding signature
            hits.append({"length": len(blob), "preview": blob[:32] + "..."})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    a = ap.parse_args()
    text = open(a.log, encoding="utf-8", errors="replace").read()
    hits = look(text)
    for h in hits:
        print(f"! a {h['length']}-character base64 blob that decodes to more base64: {h['preview']}")
    if not hits:
        print("No double-encoded base64 blob in the log.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
