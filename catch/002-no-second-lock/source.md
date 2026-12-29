# The log: The Console Door With No Second Lock

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** Nothing. Sign-in events are there. Send them to your SIEM.

**The trap:** The region of the event depends on the kind of user and on the address of the login page. Search in all regions.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Sign in with a test user, wait 15 minutes, and search for it in every region.
