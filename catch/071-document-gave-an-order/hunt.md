# Hunt: The Document That Gave an Order

**What can our assistant do after it has read a document of a stranger?**

1. Make a list of the documents that the assistant reads: mail, tickets, files, web pages.
2. For each one, ask who can write into it.
3. Write down what the assistant may do afterwards. This list is the risk, and not the sentences.

**Normal:** Letters, handbooks and recipes. Many of them are full of orders for people.

**Strange:** You cannot see it in the text. You see it in what the assistant does next.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 071 your-log.jsonl`
