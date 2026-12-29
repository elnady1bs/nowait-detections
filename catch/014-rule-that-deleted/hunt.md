# Hunt: The Bucket Rule That Deleted Everything Quietly

**Which of our buckets delete files by themselves, and after how many days?**

1. Take every PutBucketLifecycle event of the last 90 days.
2. Read the number of days, the folder and the word Enabled. Sort by the number.
3. For each bucket with less than eight days, ask the owner. Then compare the number of files today and last week.

**Normal:** Logs that end after a year. A folder for temporary files that ends after a day.

**Strange:** A rule for the whole bucket. A rule that a person made and not the pipeline. Fewer files, and no call that deleted them.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 014 your-log.jsonl`
