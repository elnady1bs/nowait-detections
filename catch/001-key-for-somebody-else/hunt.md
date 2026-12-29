# Hunt: The Key Had Another Name on It

**Who made an access key for somebody else in the last 90 days, and did that person ask for it?**

1. Take every CreateAccessKey event where the name in the request is not the name of the caller. Include callers that work through a role.
2. Group them by caller. Most companies have two or three callers who do this as their job.
3. For the rest, ask the person whose name is on the key. Do not ask the caller first.

**Normal:** A few keys a month, made by the same few people or by one pipeline, for service users with known names.

**Strange:** A caller who never did it before. A key for a user with more rights than the caller. Two keys for one user within minutes.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 001 your-log.jsonl`
