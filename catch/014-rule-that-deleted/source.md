# The log: The Bucket Rule That Deleted Everything Quietly

**You need:** CloudTrail management events for the rule. The number of files comes from the metrics of the bucket.

**Switch on:** Versions of files, and a lock on the buckets that you cannot lose.

**The trap:** The rule works inside S3. AWS writes that CloudTrail does not record these deletions, and that new events for them start on 18 January 2027 for trails with data events of S3.

**The cost:** Management events are cheap. Data events cost money for each event.

**Does it arrive?** Make a rule in an empty test bucket and look for the event.
