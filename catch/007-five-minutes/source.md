# The log: The Security Group Opened for Five Minutes

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** VPC flow logs for the second half of the answer: who came in.

**The trap:** A weekly scan sees the state of one moment. A rule that lives for five minutes is not in it.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money. Flow logs cost more. Start with the networks that have public addresses.

**Does it arrive?** Open port 65000 of an empty test group and search for the event.
