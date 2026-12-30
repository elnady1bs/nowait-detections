# Hunt: The Search That Crossed Two Customers

**Which pages did our assistant find for a customer, although they belong to another one?**

1. Write two names on each line of the search: who asks, and who owns the page.
2. Take the lines where the names are different. Leave out pages for everyone.
3. Then count the pages without an owner. Each one can come up for anybody.

**Normal:** His own pages, and the help pages that are for all.

**Strange:** A contract of somebody else. A page from an old import that has no owner.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 076 your-log.jsonl`
