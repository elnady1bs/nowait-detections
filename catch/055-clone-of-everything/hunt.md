# Hunt: The Clone of Everything

**Who copied more different repositories this week than a normal person needs?**

1. Make the rows with catch/windows.py, or run the query. One row for each person and day.
2. Count different repositories, and not copies.
3. Leave out the robots that you know. Look at the top three.

**Normal:** Two or three a day. Eight on the first day of a new colleague.

**Strange:** Twenty different ones in an hour. Repositories of a team that he never worked with.

The query is in `siem/`, and the source of it is `rule.yml`. To try it on a local file: `python3 catch/catch.py 055 your-log.jsonl`
