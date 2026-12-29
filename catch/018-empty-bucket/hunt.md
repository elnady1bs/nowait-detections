# Hunt: From One Leaked Key to an Empty Bucket

**Which key made a list, read files and removed files on the same day?**

1. Take the rows of catch/windows.py, or the query in siem/. One row for each key and day.
2. Take away the jobs that move files. You know them by name.
3. Read the rest from the first call to the last. The story is in the order.

**Normal:** Jobs that move files. They do the same steps every night, from the same address.

**Strange:** A key of a person. A first call that asks who it is. A new address.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 018 your-log.jsonl`
