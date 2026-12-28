#!/usr/bin/env python3
"""A long-lived key is used from one place and reads a steady set; a new place is
the leak. This reads key files found in repos or git history, the key usages seen
(each with the source and whether it is one the workload uses), and cross-account
copies. It flags a key file found in a repo or history (the leak before use,
sorted first), a key used from a source the workload never uses, and data copied
to an account you do not own. It reads JSON and changes nothing.

  leaked_key_hunt.py events.json

Input: {"known_sources": ["10.0.0.0/8"],
        "repo_findings": [{"where": "git history of app-repo"}],
        "usages": [{"source": "203.0.113.5"}],
        "copies": [{"to": "999999999999", "owned": false}]}
"""
import argparse, json

FOUND = "a service-account key found in"


def look(data):
    known = set(data.get("known_sources", []))
    hits = []
    for r in data.get("repo_findings", []):
        hits.append({"reason": f"{FOUND} {r.get('where','?')}", "rank": 0})
    for u in data.get("usages", []):
        if u.get("source") not in known:
            hits.append({"reason": f"a service-account key used from {u.get('source','?')}, a new source", "rank": 1})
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
        print("   no key files found, every key used from a known source, and no data left to an account you do not own")


if __name__ == "__main__":
    main()
