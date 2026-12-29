# Hunt: The Service That Ran a Shell

**Which of our services start other programs, and which ones have to?**

1. Take the starts of programs whose parent has an open port.
2. Group by service and program. The list is short in most companies.
3. For each line, ask the team: is this your code? Write the honest ones down with their words.

**Normal:** A service that makes a PDF. A service that calls a converter for pictures.

**Strange:** A shell under a web program. Small programs that only say who you are.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 035 your-log.jsonl`
