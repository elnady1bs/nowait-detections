# The log: The Key Had Another Name on It

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** A trail, or another copy that leaves the account, because 90 days are over before most investigations begin.

**The trap:** IAM events are written in US East (N. Virginia), wherever you work. In another region the search is empty and looks like good news.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Make a key for a test user, wait 15 minutes, and search for it. Write down how long it took.
