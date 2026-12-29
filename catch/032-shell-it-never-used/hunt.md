# Hunt: The Image With a Shell It Never Used

**Which of our workloads never started a shell in the last two weeks?**

1. Take the starts of sh, bash, dash, ash and zsh in containers for two weeks.
2. Make two lists: workloads with a shell, and workloads without one.
3. For the second list, a shell is an alert from today. For the first list, ask if the shell can go.

**Normal:** Health checks and start scripts, in the same workloads each day.

**Strange:** A shell under a web program. The first one after months.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 032 your-log.jsonl`
