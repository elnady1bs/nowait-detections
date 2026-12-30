# Hunt: The GitOps Commit With No Ticket

**Which changes did our cluster take last week that no second person had seen?**

1. Make the rows with catch/windows.py, or run the query. One row for each commit that the cluster took.
2. Leave out the robots that only raise a version.
3. Read what is left. It is short.

**Normal:** The robot that raises versions, many times a day. One repair at night.

**Strange:** A change of rights without a review. The robot in a folder where it never works.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 056 your-log.jsonl`
