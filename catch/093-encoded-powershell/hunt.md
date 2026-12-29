# Hunt: The Flag Had Thirty Spellings

**Which accounts start PowerShell with a coded command, and what do the commands say?**

1. Take the process starts of the last 30 days that match the rule.
2. Group by account, computer and parent program. Automation tools make a large and boring group.
3. Decode the text of the small groups. It is base64 of UTF-16 text.
4. Look for downloads, for names of other computers, and for a second coded text inside.

**Normal:** One automation account on many computers, always with the same parent program.

**Strange:** A person’s account. Word, Excel or a browser as the parent. A server that never did it.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 093 your-log.jsonl`
