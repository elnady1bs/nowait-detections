# Hunt: The MCP Server That Changed Its Description

**Do our MCP servers still say the same as on the day when somebody read them?**

1. Ask each server for its list of tools, each morning.
2. Make a fingerprint of name, description and the texts of the parameters.
3. Compare it with the fingerprint from the day of the approval. Read what is different.

**Normal:** The same fingerprint for weeks. Then a new version, with a note of the maker.

**Strange:** A longer description under the same version. A text that speaks to the model and not to you.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 082 your-log.jsonl`
