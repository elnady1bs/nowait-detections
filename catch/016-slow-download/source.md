# The log: The Slow Download From Storage

**You need:** Data events of S3 for the buckets with personal data. They are off by default.

**Switch on:** Rights by folder. Then the shop cannot read invoices, and you do not need this rule.

**The trap:** Event history has no data events. If you did not switch them on, there is nothing to search.

**The cost:** You pay for each data event. Choose three buckets, not all.

**Does it arrive?** Read one file from a test bucket, and search for GetObject.
