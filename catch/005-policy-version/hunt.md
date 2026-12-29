# Hunt: The Policy Version That Opened Everything

**Which policies got a new version in the last 90 days, and what does the new version allow?**

1. Take each CreatePolicyVersion and each SetDefaultPolicyVersion.
2. For the first, compare the new text with the version before. For the second, open the policy and read the version. The event does not contain it.
3. Ask the owner of the application, not the person who made the change.

**Normal:** Changes from the pipeline, each with a review.

**Strange:** A star for the actions. A change from the console. An old version that comes back at night.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 005 your-log.jsonl`
