# Hunt: The Answer That Was Really a Script

**Where does our page show an answer of the assistant as a piece of the page and not as text?**

1. Search your code for the place where the answer goes into the page.
2. Is it written as text, or as HTML?
3. Switch on a policy that only reports, and read a week of reports.

**Normal:** No report. Sometimes an old button of your own.

**Strange:** A report from the page with the assistant.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 074 your-log.jsonl`
