# Hunt: The Key That Asked Everything First

**Which keys asked the most different questions in ten minutes, and are they scanners that we know?**

1. Count different calls and different services for each key, in windows of ten minutes. catch/windows.py does it for a file.
2. Sort by different calls, not by the number of calls.
3. The top of the list is your own scanner or an incident. There is not much in between.

**Normal:** One or two scanners, always the same key, always at the same hour.

**Strange:** A key that made one kind of call for a year and now makes forty. All regions within minutes.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 009 your-log.jsonl`
