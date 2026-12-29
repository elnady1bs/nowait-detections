# Hunt: The Deploy Key Added on Friday

**Which keys can write into our repositories without a person, and who made them?**

1. Make a list of all deploy keys with the right to write.
2. For each one, ask what it is for. No answer means: remove it.
3. Then search the log for each new one of the last 90 days.

**Normal:** One or two for release robots, some years old.

**Strange:** A title like ci or test. A key in a repository that has no robot.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 047 your-log.jsonl`
