# Hunt: The App That Got a Second Password

**Which apps got a new secret, certificate or trust in the last 90 days, and who added it?**

1. Take every change where KeyDescription or FederatedIdentityCredentials is in the list of changed properties.
2. Compare the old value with the new one. Two secrets where there was one: who uses the second?
3. Sort the apps by their rights. Start with those that can read all mail or change the directory.

**Normal:** The same few owners, some days before a secret ends.

**Strange:** A second secret while the first is still good for months. A trust for a repository that is not yours. An owner who never did it.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 010 your-log.jsonl`
