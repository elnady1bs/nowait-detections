# Hunt: The Request From Nobody

**Which answers does our cluster give to somebody who does not say who he is?**

1. Take the accepted requests of system:anonymous.
2. Leave out the health checks and the card cluster-info that a new node reads.
3. For each line that is left, find the binding for system:unauthenticated or system:anonymous, and remove it.

**Normal:** Health checks all day. Scanners that are refused.

**Strange:** A list of pods with code 200. The page /metrics from the internet.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 025 your-log.jsonl`
