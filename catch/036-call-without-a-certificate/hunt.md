# Hunt: The Call Without a Certificate

**Which services still accept calls without a certificate, and from whom?**

1. Take the accepted calls where the field for TLS is empty.
2. Leave out the health checks of the nodes.
3. Each line that is left is a service that has to move, or a stranger. Put a name and a date next to it.

**Normal:** Health checks. One or two old services on the list of the migration.

**Strange:** A web pod that talks to payments in plain text. An address that no workload has.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 036 your-log.jsonl`
