# Hunt: One Request Through Seven Services

**Which requests from the internet made our database or a program do something that no visitor needs?**

1. Make the rows with catch/windows.py, or run the query. One row for each trace, with the lines of the database and of the sensor next to it.
2. Take the traces that begin at the gateway. Sort them by the number of rows.
3. Then count the lines without a trace. Each one is a service that loses the number.

**Normal:** A few rows for a page, some hundred for a long history.

**Strange:** A page that reads the whole table. A program under a service that never starts one.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 044 your-log.jsonl`
