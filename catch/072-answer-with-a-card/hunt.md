# Hunt: The Answer With a Card Number

**Did our assistant ever write a card number into an answer?**

1. Make the rows with catch/windows.py, or run the query. The rows have no number, only the last four digits.
2. Look at the answers with a long number and a fitting check digit.
3. Open them with the person who may see card data. Nobody else.

**Normal:** Order numbers. One in ten has a check digit that fits by chance.

**Strange:** A number that fits, in an answer for somebody without an account.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 072 your-log.jsonl`
