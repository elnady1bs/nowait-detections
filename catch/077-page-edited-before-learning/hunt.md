# Hunt: The Page Edited Before It Was Learned

**Which answers of our assistant changed after an edit that nobody had checked?**

1. Write ten questions that matter, and ask them each night. Keep a fingerprint of the page that answers.
2. Take the nights when one of them changed.
3. Open the history of the page. Who changed it, and who looked at it?

**Normal:** The owner writes a new price, somebody checks it, and the answer changes in the same night.

**Strange:** A new bank account on a page about payments. An edit late on Friday.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 077 your-log.jsonl`
