# Hunt: The Call Path Nobody Designed

**Which pairs of services spoke for the first time this week, although we know both of them?**

1. Make the rows with catch/windows.py, or run the query. One row for each day, caller and callee.
2. Take the pairs with no earlier day.
3. Leave out services that are new themselves. What is left is short, and each line needs a release or a reason.

**Normal:** A new service with two new pairs. A weekly report.

**Strange:** A newsletter that calls payments. A mail service that calls back.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 039 your-log.jsonl`
