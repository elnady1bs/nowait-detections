#!/usr/bin/env python3
"""A web-fetch feature has no reason to reach a link-local or internal address,
so that is the SSRF in the open. This reads the server-side fetches seen, each
resolved to the final IP it connected to, and the application's cloud-role calls.
It flags a fetch whose final IP is link-local, loopback, or private (the SSRF
reaching inside, sorted first) and a role call marked as from a place or pattern
the role never used (the stolen key). It reads JSON and changes nothing.

  ssrf_fetch_hunt.py events.json

Input: {"fetches": [{"url": "http://x/", "final_ip": "169.254.169.254"}],
        "role_calls": [{"action": "s3:ListBucket", "normal": false}]}
"""
import argparse, json

INSIDE = "reached an internal address"


def _is_internal(ip):
    try:
        parts = [int(x) for x in ip.split(".")]
    except (ValueError, AttributeError):
        return False
    if len(parts) != 4:
        return False
    a, b = parts[0], parts[1]
    if a == 127:                       # loopback
        return True
    if a == 169 and b == 254:          # link-local (incl. metadata 169.254.169.254)
        return True
    if a == 10:                        # private
        return True
    if a == 172 and 16 <= b <= 31:     # private
        return True
    if a == 192 and b == 168:          # private
        return True
    return False


def look(data):
    hits = []
    for f in data.get("fetches", []):
        ip = f.get("final_ip", "")
        if _is_internal(ip):
            hits.append({"reason": f"a server-side fetch {INSIDE} ({ip})", "rank": 0})
    for c in data.get("role_calls", []):
        if c.get("normal") is False:
            hits.append({"reason": f"the app role made {c.get('action','a call')} from a place it never used", "rank": 1})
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
        print("   every fetch resolved to an external address and the app role was used only as usual")


if __name__ == "__main__":
    main()
