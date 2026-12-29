# Hunt: The Sidecar That Saw the Exit

**Which of our services sent data to a new address in the last week, and which entry of the list let them out?**

1. Make the rows with catch/windows.py, or run the query. One row for each service, outside address and day.
2. Take the rows where the entry of the list has a star.
3. Leave out the addresses that this service used before. For each line that is left, ask what was sent.

**Normal:** The same three or four addresses for each service, for months.

**Strange:** A shop that sends to storage with a number in its name. A first delivery at night.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 043 your-log.jsonl`
