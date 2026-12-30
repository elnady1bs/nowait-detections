# Hunt: Fifty Polite Questions

**Which accounts heard no to many different topics on one day?**

1. Make the rows with catch/windows.py, or run the query. One row for each account and day.
2. Sort by the number of different topics that were refused.
3. Read the first ten rows. For each one, ask what the person wanted.

**Normal:** Nothing refused. Now and then one or two, and the person goes on with something else.

**Strange:** Nine different topics refused, with polite questions in between. The same questions in many short talks.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 079 your-log.jsonl`
