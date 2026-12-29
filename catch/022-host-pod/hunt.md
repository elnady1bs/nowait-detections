# Hunt: The Pod That Asked for the Host

**Which workloads broke the baseline in the last 30 days, and who let them in?**

1. Put the label pod-security.kubernetes.io/audit=baseline on every namespace that has no rule. It refuses nothing.
2. Wait for a week of normal work.
3. Take every event with the annotation audit-violations. Group by namespace, then by account.
4. For each line, find an owner or take the workload away.

**Normal:** The same few agents for logs, storage and network, each time a node or a version changes.

**Strange:** A pod that a person started with kubectl. A name such as debug or test. A namespace that has no agent.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 022 your-log.jsonl`
