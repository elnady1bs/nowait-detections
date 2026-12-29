# Hunt: The Admin Route Called From Inside

**Which services called an admin route in the last 30 days, and which of them have a reason?**

1. Take the accepted calls where the route begins with /admin/. Use the route that the service chose, not the address as it was written.
2. Group by caller. Two or three names are normal.
3. For each name, write down the reason. No reason means that the right goes away.

**Normal:** The back office. A monitor that reads one page.

**Strange:** A service for recommendations. An address with two slashes or strange capital letters.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 037 your-log.jsonl`
