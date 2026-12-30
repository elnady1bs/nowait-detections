# Hunt: The Workflow File in a Pull Request

**Who from outside changed our pipeline, or a script that it runs, and did it run before somebody read it?**

1. Write down which files your pipeline runs. It is more than the workflow file.
2. Search the pull requests of the last 90 days for these files.
3. Leave out the team. Look at the first run of each one that is left.

**Normal:** The team, each week. Now and then a helper who raises a version.

**Strange:** A small change with a new address or with the name of a secret.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 049 your-log.jsonl`
