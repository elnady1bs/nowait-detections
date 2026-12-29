# The log: StopLogging Was the Last Line

**You need:** CloudTrail management events, with a copy in a second account.

**Switch on:** An organization trail. The accounts below cannot stop it.

**The trap:** If the only copy is in the same account, the person who stops the trail can also empty the bucket.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Stop a test trail and search for StopLogging. It has to arrive in the second account.
