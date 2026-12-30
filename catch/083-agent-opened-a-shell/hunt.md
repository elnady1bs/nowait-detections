# Hunt: The Agent That Opened a Shell

**Which programs did our coding agent start outside of its box?**

1. Take all program starts that have the agent above them.
2. Leave out those that ran in the box.
3. What is left is short. Each line needs a reason.

**Normal:** Hundreds of starts in the box, and one outside: the program that makes the box.

**Strange:** A shell or a Python program next to the box. The same program in and outside on one day.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 083 your-log.jsonl`
