#!/usr/bin/env python3
"""The vendor assuming your role is normal; the assume without the secret word is
not. This reads the vendor accounts you expect, the assume-role events seen (each
marked whether the ExternalId was present and the source account), and any
cross-account data copies (each with the destination account and whether you own
it). It flags an assume with no ExternalId (not for you, sorted first), an assume
from an account that is not the vendor, and data copied to an account you do not
own. It reads JSON and changes nothing.

  vendor_assume_hunt.py events.json

Input: {"vendor_accounts": ["111111111111"],
        "assumes": [{"source": "111111111111", "external_id": false}],
        "copies": [{"to": "999999999999", "owned": false}]}
"""
import argparse, json

NOID = "no ExternalId"


def look(data):
    vendors = set(data.get("vendor_accounts", []))
    hits = []
    for a in data.get("assumes", []):
        if a.get("external_id") is False:
            hits.append({"reason": f"an assume of the vendor role with {NOID}", "rank": 0})
    for a in data.get("assumes", []):
        src = a.get("source", "?")
        if src not in vendors:
            hits.append({"reason": f"an assume from {src}, which is not the vendor", "rank": 1})
    for c in data.get("copies", []):
        if c.get("owned") is False:
            hits.append({"reason": f"data copied to account {c.get('to','?')}, which you do not own", "rank": 1})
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
        print("   every assume carried the ExternalId from the vendor's account, and no data left to an account you do not own")


if __name__ == "__main__":
    main()
