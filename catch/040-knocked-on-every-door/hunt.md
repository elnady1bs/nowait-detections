# Hunt: The Service That Knocked on Every Door

**Which workload tried the largest number of different closed doors yesterday?**

1. Make the rows with catch/windows.py, or run the query. One row for each workload and day.
2. Count different doors that refused, and not connections. A door is an address and a port.
3. Look at the first three names. Most workloads have zero or one.

**Normal:** A service whose database is down: many connections, one door. A monitor: many doors, all open.

**Strange:** Eight or more closed doors. One new door every few minutes, in a straight line.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 040 your-log.jsonl`
