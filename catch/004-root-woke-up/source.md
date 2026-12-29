# The log: The Root Account Woke Up

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** A trail for all accounts. Each account has its own root.

**The trap:** Root has no user name in the event. A search for the name root finds nothing and looks like good news.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Sign in with root once, as a planned test, and look at a page. Both events have to arrive.
