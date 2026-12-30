# Hunt: The Runner That Kept a Guest

**What is running on our build machines before a job begins?**

1. Take one build machine and stop giving it jobs for a minute.
2. List everything that still runs, with the whole path and the time when it began.
3. Cross out what you started yourself. The rest came with a job.

**Normal:** The runner itself. A cache, if you have one.

**Strange:** A program in a folder for temporary files. The name of the cache with another path.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 053 your-log.jsonl`
