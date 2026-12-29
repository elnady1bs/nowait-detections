# Hunt: One Slow Caller, Forty Slow Services

**Which caller made the most second attempts yesterday, and how many does it usually make?**

1. Make the rows with catch/windows.py, or run the query. One row for each caller and run.
2. Count second and later attempts, not calls.
3. Compare each caller with its own earlier days. The first name on the list is where you start.

**Normal:** A few second attempts everywhere. Many calls at the edge on the day of a sale.

**Strange:** One caller with a hundred second attempts, while everybody else has three.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 042 your-log.jsonl`
