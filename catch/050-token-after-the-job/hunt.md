# Hunt: The Pipeline Token Used After the Job

**Which tokens of our pipeline still open something after their job is over?**

1. Make the rows with catch/windows.py, or run the query. One row for each token, with the end of its job next to it.
2. Take the rows with a use after the end. Leave out the first minute.
3. For each service in these rows, ask why it still says yes.

**Normal:** Nothing after the end. Sometimes a job that cleans up for some seconds.

**Strange:** A use twenty minutes later. A token that lives for a whole day.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 050 your-log.jsonl`
