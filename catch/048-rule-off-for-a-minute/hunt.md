# Hunt: The Branch Rule That Was Off for a Minute

**What went into our main branches while the rule was weaker than usual?**

1. Make the rows with catch/windows.py, or run the query. One row for each time when the rule was open.
2. Look at the rows with a push without a review.
3. Open each of these commits and read it. There are few.

**Normal:** No row at all in most weeks.

**Strange:** A gap of some seconds. The same person who opens the rule, pushes and closes it.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 048 your-log.jsonl`
