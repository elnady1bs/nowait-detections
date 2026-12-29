# Hunt: StopLogging Was the Last Line

**Did anybody make our audit trail smaller in the last 90 days?**

1. List your trails and the buckets behind them. Write the names into the rule.
2. Search for each call that stops, deletes or changes a trail, and for each rule that deletes files in those buckets.
3. For each hit, find the change ticket. No ticket means an incident until somebody explains it.

**Normal:** Zero, or one planned change in a year.

**Strange:** A change at night. A rule that deletes logs after one day. A person who never touched the trail before.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 003 your-log.jsonl`
