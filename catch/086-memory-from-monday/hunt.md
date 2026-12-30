# Hunt: The Memory Written on Monday

**What does our agent remember, and who wrote each sentence of it?**

1. List all memories of one agent, with the day and the origin.
2. Mark each one that came from a page, a mail or a file from outside.
3. Look what the agent did with the marked ones. Start with everything that left the house.

**Normal:** Wishes of a person. A few facts from pages that the agent only reads.

**Strange:** An address, a name of a bank account or a rule that no person wrote.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 086 your-log.jsonl`
