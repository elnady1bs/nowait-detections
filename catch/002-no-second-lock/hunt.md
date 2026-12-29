# Hunt: The Console Door With No Second Lock

**Who came into the cloud console in the last 90 days with only a password?**

1. Take every ConsoleLogin that worked and says MFAUsed No.
2. Put the roles in a second list. Their MFA is in the log of your identity provider, not here.
3. For each user and for root, ask why there is no second lock, and add it today.

**Normal:** No user and no root in the first list. Many roles in the second one, if you use single sign-on.

**Strange:** Root in the first list. A user who came in from a new network. A user who failed several times before.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 002 your-log.jsonl`
