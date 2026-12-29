# Hunt: The Cloud Role Taken by Another Repository

**Which repositories and branches really took our role for production in the last month?**

1. Take all events where a role was taken with a token of the pipeline.
2. Group them by the subject. The subject has the repository and the branch.
3. Compare the list with the one that you have in your head.

**Normal:** One line for each application, always from the main branch.

**Strange:** A repository for tests. A pull request. A name that begins like ours.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 051 your-log.jsonl`
