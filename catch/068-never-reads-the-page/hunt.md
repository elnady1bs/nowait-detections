# Hunt: The Buyer Who Never Reads the Page

**Which orders were paid without a product page and without a basket?**

1. Make the rows with catch/windows.py, or run the query. One row for each visit with a payment.
2. Keep the rows without a product page and without a basket.
3. Look at what they bought. Is it always the same thing?

**Normal:** None, or orders that your own plan makes each month.

**Strange:** New accounts, one thing, the same hour.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 068 your-log.jsonl`
