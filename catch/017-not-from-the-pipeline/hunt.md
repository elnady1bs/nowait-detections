# Hunt: The Function Nobody Deployed From the Pipeline

**Who changed the code of a function in the last 90 days without the pipeline?**

1. Take every event that starts with UpdateFunctionCode.
2. Take away the role of the pipeline. What is left should be short.
3. For each line, compare the code that runs now with the code in the repository.

**Normal:** Only the role of the pipeline. An emergency fix once in a few months.

**Strange:** A person at night. A role that belongs to support. A function that has strong rights.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 017 your-log.jsonl`
