# Hunt: The Replication Nobody Scheduled

**From which addresses did somebody ask for a copy of our directory?**

1. Take event 4662 with one of the two rights for replication.
2. Find the logon with the same number. It has the address.
3. Compare the addresses with the list of your domain controllers.

**Normal:** Domain controllers. The server that copies passwords to the cloud, if you have one.

**Strange:** An address of a laptop. The name of a domain controller, and the wrong address.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 098 your-log.jsonl`
