# Hunt: The Old Version Still Has Visitors

**Which routes of ours answered last month, and are not in our own list?**

1. Take all routes that answered with code 200, and count them.
2. Put your list of routes next to it.
3. Each route without a partner in the list gets an owner or a closed door.

**Normal:** The routes of today. One partner on an old route, with a date.

**Strange:** A route with the word beta. An old route with a new visitor.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 062 your-log.jsonl`
