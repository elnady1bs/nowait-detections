# Hunt: The Shell Inside the Pod

**Who went into a running pod in the last 30 days, and through which door?**

1. Take the audit events where the subresource is exec, attach or ephemeralcontainers.
2. Group by account. A name that starts with system:serviceaccount is a program.
3. For each person, look for a ticket. For each program, ask why it needs a shell.

**Normal:** A few people in an emergency. The test pipeline in the test namespace.

**Strange:** A program that opens a shell in another pod. A shell at night. A second container that somebody put into a pod.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 021 your-log.jsonl`
