# Hunt: The Phone That Kept Asking

**Who refused five or more pushes in ten minutes, and did one of them end with yes?**

1. Count the failed pushes for each user in windows of ten minutes. catch/windows.py does it for an Okta export.
2. Mark the windows where the last push was approved. Call these people today.
3. The other windows are not harmless. Somebody has these passwords.

**Normal:** One failed push, then a good one.

**Strange:** Seven failures in a minute. An approval at the end. The login comes from one network and the phone is in another.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 011 your-log.jsonl`
