# Hunt: The Query That Cost a Thousand

**Which single request cost us the most work last week, and who sent it?**

1. Make the rows with catch/windows.py, or run the query. One row for each query, with its work.
2. Sort by the work and not by the number of requests.
3. For the top ten, ask if this caller always does it.

**Normal:** A page with forty steps. A report with two thousand, on the first day of each month.

**Strange:** A caller without a past, and a query that nobody wrote for a page.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 067 your-log.jsonl`
