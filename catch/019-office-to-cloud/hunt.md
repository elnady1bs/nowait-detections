# Hunt: From Office Admin to Cloud Owner

**Who can give himself a role in the other cloud, and did anybody do it?**

1. In the directory, take every app role whose value names a role of AWS. Write down who gave it.
2. In AWS, take the sessions that came through the directory, and every change of a trust.
3. Join the lists by the name of the person. One name in all of them is a talk today.

**Normal:** The directory team gives roles, and other people use them.

**Strange:** The giver and the user are the same person. A change of trust some minutes after the first use.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 019 your-log.jsonl`
