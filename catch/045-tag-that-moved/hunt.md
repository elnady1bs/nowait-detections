# Hunt: The Tag That Moved Under the Pipeline

**Which of our workflows use an action by its name, and would take whatever this name means tomorrow?**

1. Search all workflow files for the word uses.
2. Every line without 40 letters and numbers behind the @, and without an entry in a lockfile, goes on the list.
3. Sort by the secrets that this workflow has. Begin at the top.

**Normal:** A short list that gets shorter each week.

**Strange:** A finished version, for example v4.0.0, that has another commit than yesterday.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 045 your-log.jsonl`
