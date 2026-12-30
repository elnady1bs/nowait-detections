# Hunt: The Error That Told Too Much

**Did a stranger ever get a page with the names of our files and the numbers of our lines?**

1. Take one day of answers from the service or from the proxy before it.
2. Search for the shape: the word File, a path, the word line and a number.
3. For each hit, look if the caller was outside.

**Normal:** Short errors with a number. A help page that explains errors.

**Strange:** A path on our server. The name of a library with its version.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 061 your-log.jsonl`
