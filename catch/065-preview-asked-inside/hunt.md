# Hunt: The Preview That Asked an Inside Address

**Did a service that opens links for strangers ever connect to an address inside our network?**

1. Take the log of the service, or the flows that leave it.
2. Keep the lines where the address of the connection is an inside address.
3. For each one, look at the name in the link. Is it a page of ours?

**Normal:** Links to pages outside. One or two pages of ours that have an inside address.

**Strange:** A name that nobody knows, and behind it an address of our own network.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 065 your-log.jsonl`
