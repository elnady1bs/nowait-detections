# Hunt: The Customer Who Read Their Neighbors

**Did any customer get something that belongs to another customer?**

1. Ask the team if the log has the owner of the thing, next to the user. Most logs do not.
2. If it has, take all answers with code 200 where the two differ.
3. Leave out shared things and the support. The rest should be zero.

**Normal:** Zero. A shared order. The support, with a ticket.

**Strange:** One line is enough.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 059 your-log.jsonl`
