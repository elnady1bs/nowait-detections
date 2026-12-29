# The log: From One Leaked Key to an Empty Bucket

**You need:** CloudTrail management events for the lists of buckets, and data events for reading and removing files.

**Switch on:** Data events for the buckets that would hurt. Without them the middle of the story is missing.

**The trap:** ListBuckets and DeleteBucket are management events. GetObject and DeleteObject are not, and they are off by default.

**The cost:** You pay for each data event.

**Does it arrive?** Read and remove one test file, and look for both events.
