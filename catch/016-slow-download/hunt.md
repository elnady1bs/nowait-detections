# Hunt: The Slow Download From Storage

**Which identity reads files that it never read before, day after day?**

1. Take the rows of catch/windows.py, or the query in siem/. It needs data events of S3.
2. Compare each identity with its own last month, not with the others.
3. Look at the names of the new files. A shop that reads invoices is a question for its owner.

**Normal:** A few new files a day for the shop. Hundreds for the backup, and that is also its usual number.

**Strange:** The same number every day. Old files. A folder that this program has nothing to do with.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 016 your-log.jsonl`
