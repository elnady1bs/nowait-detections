# Hunt: The Root Account Woke Up

**When did a person last use the root account, and who was it?**

1. Take every event with the identity type Root. Leave out the ones that AWS made.
2. Group them by day and address.
3. For each day, name the person and the task. If nobody can, it is an incident.

**Normal:** Two or three days in a year, with a ticket.

**Strange:** A page that was opened at night. A new MFA device. An access key for root.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 004 your-log.jsonl`
