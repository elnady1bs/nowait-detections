# Hunt: The Key That Bought the Night Shift

**Which keys called a model from a region or an address that they had never used before?**

1. Make the rows with catch/windows.py, or run the query. One row for each key, region and day.
2. Take the rows where the region or one of the addresses is new for this key.
3. Leave out the first day of a key. For each row that is left, ask the owner of the key.

**Normal:** One region and one or two addresses for each key, for months.

**Strange:** A region that nobody in the company chose. Many calls in one hour, from a key that makes two a day.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 075 your-log.jsonl`
