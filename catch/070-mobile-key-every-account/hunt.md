# Hunt: From a Mobile App Key to Every Account

**How many phone numbers did one address ask about without signing in?**

1. Make the rows with catch/windows.py, or run the query. One row for each address and hour.
2. Take the number of phone numbers that were asked and then left.
3. Look at the top five, and at the accounts that they opened.

**Normal:** Zero or one. A mobile network has many numbers, and nearly all of them sign in.

**Strange:** Thirty numbers, and one of them opens after many wrong codes.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 070 your-log.jsonl`
