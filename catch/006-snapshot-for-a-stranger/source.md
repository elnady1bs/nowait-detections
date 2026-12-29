# The log: The Snapshot Shared With a Stranger

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** Block public access for snapshots, in each region. It stops the word all and not a private share.

**The trap:** You see the share. You do not see it when the other side reads the copy in their own account.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Share an empty test snapshot with your second account and search for the event.
