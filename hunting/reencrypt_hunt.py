#!/usr/bin/env python3
"""The lock-up is slow and loud in CloudTrail. This reads S3 and KMS events and
flags the ransomware pattern: a surge of PutObject that sets a server-side
encryption key that is not the bucket's normal one (re-encryption), a surge of
DeleteObjectVersion with versioning suspended (recovery destroyed), and a
ScheduleKeyDeletion or DisableKey on a live key (the reversible nuclear option).
The key-deletion event sorts first, because it is a countdown you can still
cancel. Planned lifecycle deletions are passed. It reads JSON and changes nothing.

  reencrypt_hunt.py events.json

Input: {"normal_key":"kms-prod", "planned_lifecycle": true/false,
        "events": [
          {"type":"put","count":9000,"sse_key":"kms-attacker"},
          {"type":"delete_versions","count":9000,"versioning_suspended":true},
          {"type":"schedule_key_deletion","key":"kms-prod"}
        ]}
"""
import argparse, json


def look(data):
    normal = data.get("normal_key")
    planned = data.get("planned_lifecycle", False)
    hits = []
    for e in data.get("events", []):
        t = e.get("type")
        if t == "schedule_key_deletion" or t == "disable_key":
            hits.append({"reason": f"a live key ({e.get('key','?')}) was scheduled for deletion or disabled: a reversible countdown, cancel it", "rank": 0})
        elif t == "put" and e.get("sse_key") and e.get("sse_key") != normal and e.get("count", 0) >= 100:
            hits.append({"reason": f"{e.get('count')} objects re-encrypted under {e.get('sse_key')}, not the bucket key", "rank": 1})
        elif t == "delete_versions" and e.get("count", 0) >= 100 and not planned:
            extra = " and versioning was suspended" if e.get("versioning_suspended") else ""
            hits.append({"reason": f"{e.get('count')} object versions deleted{extra}: recovery being destroyed", "rank": 1})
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
        print("   no re-encryption surge, no bulk version deletion, no key-deletion scheduling")


if __name__ == "__main__":
    main()
