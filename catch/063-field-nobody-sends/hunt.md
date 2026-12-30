# Hunt: The Field Nobody Sends

**Which fields did our service accept last month that are not in its own contract?**

1. Take the names of the fields in the messages, and not the values.
2. Compare them with the contract of the interface.
3. For each field that is left: does the service write it into the database?

**Normal:** Only the fields of the contract. A new app that is a week ahead.

**Strange:** Fields like role, credit, verified, owner.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 063 your-log.jsonl`
