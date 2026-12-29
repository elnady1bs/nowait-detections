# Hunt: The Security Group Opened for Five Minutes

**Which ports did somebody open for the whole internet in the last 90 days, and for how long?**

1. Take every rule that was added for 0.0.0.0/0 or ::/0.
2. Find the call that took it away, RevokeSecurityGroupIngress, and count the minutes between them.
3. For the open minutes, ask the flow logs who came in.

**Normal:** Ports 80 and 443 for load balancers, from the pipeline.

**Strange:** All ports. Port 22 or 3389. A rule that lived for a few minutes.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 007 your-log.jsonl`
