# Hunt: The Pod That Asked What It May Do

**Which programs in our cluster ask what they may do, and what do they look at afterwards?**

1. Take the requests selfsubjectaccessreviews and selfsubjectrulesreviews.
2. Keep the service accounts. People ask too, and that is fine.
3. For each account, count the different kinds of objects that it listed in the same ten minutes.

**Normal:** A deploy tool that asks and then writes. A controller that lists and never asks.

**Strange:** A web pod that asks. curl as the program. Seven kinds of objects in one second.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 029 your-log.jsonl`
