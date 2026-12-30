# Hunt: The Log That Said It Was Empty

**Which computers had a log that somebody cleared in the last 90 days?**

1. Search for event 1102 in the Security log and for event 104 in the System log.
2. Put them next to your list of planned work.
3. For each one that is left: what does the copy on the collector say about the hour before?

**Normal:** A test computer that somebody prepares.

**Strange:** A domain controller. A server where nobody planned work.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 094 your-log.jsonl`
