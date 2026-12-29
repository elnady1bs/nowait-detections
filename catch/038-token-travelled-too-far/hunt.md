# Hunt: The User Token That Travelled Too Far

**Which services accept a user token that was not made for them?**

1. Make the rows with catch/windows.py, or run the query. One row for each token, with all services that saw it.
2. Take the tokens that were accepted by a service that is not in the audience.
3. Compare each call with your design. What is not in the design is the alert. What is in it is a task.

**Normal:** Tokens that go from the shop to orders and payments, because somebody built it like this.

**Strange:** A newsletter service with the token of a customer. One token in two different traces.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 038 your-log.jsonl`
