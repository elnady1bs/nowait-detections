# Hunt: Many Failures, Then One Token

**Which accounts were tried from many addresses, and did one of them open?**

1. Make the rows with catch/windows.py, or run the query. One row for each account and hour.
2. Sort by the number of different addresses that failed.
3. For each account where a new address got in after that, call the person.

**Normal:** Three failures and a success from the same place. A phone with an old password.

**Strange:** Twenty addresses, one try each, and then somebody is in.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 064 your-log.jsonl`
