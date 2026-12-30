# Hunt: The Shopping List of Service Tickets

**Did anybody ask for a ticket for an account that no program uses?**

1. Make an account with a service name, a long random password, and no use at all.
2. Search event 4769 for this name. The answer has to be zero.
3. Then count for each person how many different services he asked for in ten minutes.

**Normal:** Zero for the trap. One or two services for a person.

**Strange:** Thirty services in two seconds.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 097 your-log.jsonl`
