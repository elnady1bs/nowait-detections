#!/usr/bin/env python3
"""The share is one quiet line in CloudTrail. This reads account events and
flags the moments that turn a backup into exfiltration: a snapshot shared to an
account you do not own, a backup key policy that grew an external principal, and
a burst of reads against a backup bucket by a principal that does not normally
read it. The share to an unknown account sorts first, because that is the data
leaving. It reads JSON events and changes nothing.

  snapshot_share_hunt.py events.json

Input: {"own_accounts": ["1111"],
        "events": [
          {"name":"ModifySnapshotAttribute","added_account":"9999","actor":"role/web"},
          {"name":"PutKeyPolicy","key":"backup-key","added_principal":"9999","actor":"role/admin"},
          {"name":"GetObjectBurst","bucket":"db-backup","count":12000,"actor":"role/web","usual":false}
        ]}
"""
import argparse, json

SHARE = {"ModifySnapshotAttribute", "ModifyDBSnapshotAttribute"}


def look(events, own_accounts=()):
    own = set(own_accounts)
    hits = []
    for e in events:
        n = e.get("name")
        if n in SHARE:
            acct = e.get("added_account")
            if acct and acct not in own:
                hits.append({"reason": f"snapshot shared to account {acct}, which is not yours",
                             "actor": e.get("actor"), "rank": 0})
        elif n == "PutKeyPolicy":
            acct = e.get("added_principal")
            if acct and acct not in own:
                hits.append({"reason": f"backup key {e.get('key','?')} policy grew external principal {acct}",
                             "actor": e.get("actor"), "rank": 1})
        elif n == "GetObjectBurst":
            if not e.get("usual", True) and e.get("count", 0) >= 1000:
                hits.append({"reason": f"bulk read of backup bucket {e.get('bucket','?')} ({e.get('count')} objects) by an unusual principal",
                             "actor": e.get("actor"), "rank": 2})
    hits.sort(key=lambda h: h["rank"])
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    hits = look(data.get("events", []), data.get("own_accounts", []))
    for h in hits:
        print(f"!! {h['reason']}  (actor: {h['actor']})")
    if not hits:
        print("   no share to an unknown account, no external key grant, no backup read burst")


if __name__ == "__main__":
    main()
