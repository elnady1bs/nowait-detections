# Hunt: Two Countries, and Why It Is Normal

**Who moved faster than an airplane last week, and was it only our VPN?**

1. Take the rows of catch/windows.py, or the query in siem/. Give it the addresses of your VPN.
2. Leave out the exits that you know and the computers that you know.
3. What is left is short. Ask each person two questions: where were you, and which computer was it?

**Normal:** The VPN, many times a day. Private phones.

**Strange:** An unknown computer, a second town, and a few seconds between them.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 015 your-log.jsonl`
