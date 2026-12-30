# Hunt: The Approval Given in Two Seconds

**Which large actions does an agent start after one click, and could somebody know from the button what will happen?**

1. List the ten largest things that an agent did with a yes in the last month.
2. Look at the question that the person saw. Do not look at the name of the person.
3. For each one, write a question that nobody can answer without reading.

**Normal:** Fifty small questions a day, and a yes after two seconds.

**Strange:** The same button for reading a log and for deleting customers.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 088 your-log.jsonl`
