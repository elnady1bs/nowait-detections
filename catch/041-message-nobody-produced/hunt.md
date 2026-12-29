# Hunt: The Message Nobody Produced

**Which messages did our services read that no service of ours wrote?**

1. Make the rows with catch/windows.py, or run the query. One row for each message that was read.
2. Join the id of the message with the log of the producer. The queue gives this id, and the producer has to write it down.
3. What has no partner is the alert. What has a partner with another content is the alert, too.

**Normal:** A message that is read twice. An old import without a trace.

**Strange:** A message with a good trace that belongs to another order. A large amount, and no line at the producer.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 041 your-log.jsonl`
