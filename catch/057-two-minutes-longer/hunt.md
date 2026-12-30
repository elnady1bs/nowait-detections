# Hunt: The Build That Took Two Minutes Longer

**How much do the times of our builds change on a week when nothing happened?**

1. Make the rows with catch/windows.py, or run the query. One row for each build, next to the ten before it.
2. Sort by the percent. Explain the first five.
3. Then look at the same builds in the list of addresses.

**Normal:** Some percent up and down, each day. A jump when the cache is empty.

**Strange:** You will not see it here. That is the result.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 057 your-log.jsonl`
