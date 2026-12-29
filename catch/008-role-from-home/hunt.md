# Hunt: The Server Role Used From Home

**From which addresses were the roles of our servers used in the last 30 days, and are all of them ours?**

1. Take the events where the session name is the id of a server. It starts with i-.
2. Group them by address. Leave out your private networks and the calls that AWS made for you.
3. Compare the rest with the list of your own exits. Each address that is not on the list needs an explanation today.

**Normal:** Two or three addresses, the same ones all year.

**Strange:** One address that appears once. A first call that asks who it is. Many refusals after it.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 008 your-log.jsonl`
