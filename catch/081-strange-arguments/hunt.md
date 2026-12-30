# Hunt: The Tool Called With Strange Arguments

**Which files, customers and addresses did our agents touch that their task did not need?**

1. Write a card for each kind of task: which folder, which customer, which address.
2. Take the log of the tools with the real target, after all links and dots.
3. Compare. Each line that is not on its card is a question.

**Normal:** One customer and one folder for each task.

**Strange:** The folder next to it. An address that nobody in the task named.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 081 your-log.jsonl`
