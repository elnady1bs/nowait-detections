# Hunt: The Token That Changed Continents

**Which sessions were used by two computers in the last 30 days?**

1. Take the rows of catch/windows.py, or the query in siem/. It needs the session id, the address, the system and the browser.
2. Take away the events of the phone that answers a push. They belong to the same person.
3. For each session that is left, call the person. Ask which computer is on the desk.

**Normal:** One computer in each session. Two addresses, when somebody walks from the office to the train.

**Strange:** Two systems in one session. A program that is not a browser. Four minutes between two networks.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 012 your-log.jsonl`
