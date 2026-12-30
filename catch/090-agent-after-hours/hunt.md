# Hunt: The Agent That Worked While We Slept

**What did our agents do last week when they had no task?**

1. Make the rows with catch/windows.py, or run the query. One row for each call, next to its task.
2. Take the calls whose task is closed or missing.
3. Leave out the cleaning of the first two minutes. Explain the rest.

**Normal:** Two or three calls of cleaning after each task.

**Strange:** A file that is sent hours after the end. A call without the number of a task.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 090 your-log.jsonl`
