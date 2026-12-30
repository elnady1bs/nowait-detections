# Hunt: The Dump File With Every Login

**Which programs on our servers may read the memory of the login process?**

1. Take Sysmon event 10 where the target is lsass.exe.
2. Count the programs with their numbers in GrantedAccess.
3. Cross out the numbers that allow only a look. Explain each program that is left.

**Normal:** Windows itself. A security product, with its whole path.

**Strange:** The task manager. A tool with a famous maker. Something in a folder for downloads.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 096 your-log.jsonl`
