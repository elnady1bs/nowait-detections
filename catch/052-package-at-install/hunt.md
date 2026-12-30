# Hunt: The Package That Ran at Install

**Whom do our build machines call while they install packages?**

1. Take the connections of the step that installs packages.
2. Leave out your registry. The rest should be almost nothing.
3. For each line, find the package and ask if it needs this.

**Normal:** Only the registry. One or two packages that fetch a program from their maker.

**Strange:** A package for texts that calls an address nobody knows.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 052 your-log.jsonl`
