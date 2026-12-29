# Hunt: The Service Account Seen Outside

**Which tokens of our pods were used from an address that is neither a pod nor a node?**

1. Write down how the addresses of your pods and your nodes begin.
2. Group the audit log by the id of the token. It is in the extra fields of the user.
3. Take each token that has the name of a pod and an address from somewhere else.

**Normal:** None. Pods stay at home.

**Strange:** One token with two addresses. kubectl with the account of a web pod.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 028 your-log.jsonl`
