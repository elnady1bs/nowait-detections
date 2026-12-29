# Hunt: The Files Were Locked, and the Cloud Did the Work

**Did anybody lock our files with a key that is not ours?**

1. Take the rows of catch/windows.py, or the query in siem/. It needs data events of S3.
2. Look at the account number inside the name of the key. Is it one of yours?
3. Look for the header that says that the customer brought the key. Most companies never use it.

**Normal:** One company key. A migration once in a few years, with a plan.

**Strange:** A key from an account that you do not know. A key that AWS does not have. Files that are written again on their own place.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 020 your-log.jsonl`
