# Hunt: The Build That Took Twenty Seconds Longer

**Whom did our builds call last week, in every step and not only while they install?**

1. Make the rows with catch/windows.py, or run the query. One row for each build, next to the ten before it.
2. List the addresses that each build called, in all of its steps.
3. Cross out the ones that the build needs. Explain the rest.
4. Look at the times of the same builds. You will not find the same ones.

**Normal:** The same few addresses for each project. The times go up and down each day.

**Strange:** One address that only one build called.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 057 your-log.jsonl`
