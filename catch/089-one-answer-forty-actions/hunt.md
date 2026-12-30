# Hunt: One Wrong Answer, Forty Actions

**Which single answer of our agent moved the most money last month?**

1. Make the rows with catch/windows.py, or run the query. One row for each first answer, with everything that came from it.
2. Sort by the number of actions. Look at the sum, too.
3. For the first five: did a person approve the list?

**Normal:** One answer, one action. A list in the night, with the number of a plan.

**Strange:** Many small actions with the same reason, a few seconds apart.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 089 your-log.jsonl`
