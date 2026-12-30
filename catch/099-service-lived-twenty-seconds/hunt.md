# Hunt: The Service That Lived Twenty Seconds

**Which services on our computers came over the network just before they started?**

1. Take event 7045 of the last 90 days.
2. For each one look for event 5145 on the share ADMIN$ in the five minutes before, with the same file.
3. Look at the services that are only a command, too.

**Normal:** Products that were installed on the computer itself.

**Strange:** PsExec, from a computer that is not the one of the administrators.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 099 your-log.jsonl`
