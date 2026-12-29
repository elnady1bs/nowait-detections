# Hunt: The Snapshot Shared With a Stranger

**Which copies of our disks can another account read today?**

1. Take every ModifySnapshotAttribute that adds somebody.
2. Compare the number that was added with the numbers of your own accounts.
3. For each foreign number, find the contract. Then look at the permission as it is today, because the share may still be there.

**Normal:** Your backup account, each night, from one role.

**Strange:** A number that nobody knows. The word all. A snapshot that was made one minute before.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 006 your-log.jsonl`
