# Hunt: From a Support Ticket to the Cloud Console

**Which tickets ended with a role that this kind of ticket never needs?**

1. Make the rows with catch/windows.py, or run the query. One row for each session, from the ticket to the cloud.
2. Write a list: kind of ticket, and the one role that it needs.
3. Look at each row where the two do not fit, and at each row without a ticket.

**Normal:** A small role for each kind of ticket.

**Strange:** A ticket about a slow page, and a new access key at the end.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 092 your-log.jsonl`
