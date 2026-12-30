# Hunt: From One Laptop to the Domain

**Where did people go from a computer on which somebody had read the login process?**

1. Start with each hit of case 96.
2. For this computer: who logged on somewhere else from there, and with which name?
3. Do the same for the next computer. Stop when nobody goes on.

**Normal:** Nobody goes on, because there was no hit.

**Strange:** The name of an administrator, from the laptop of somebody else.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 100 your-log.jsonl`
