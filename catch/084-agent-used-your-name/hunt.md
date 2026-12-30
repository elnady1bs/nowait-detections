# Hunt: The Agent That Used Your Name

**For which actions of our helper is the name on the line not the name of the person who asked?**

1. Make the rows with catch/windows.py, or run the query. One row for each action, with the line of the helper next to it.
2. Compare the two names: who asked, and in whose name it was done.
3. Look at the rows where they differ, or where one is missing.

**Normal:** The same name twice. A deputy, on some days.

**Strange:** An approval in the name of the boss, asked for by somebody from her team.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 084 your-log.jsonl`
