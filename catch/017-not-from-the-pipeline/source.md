# The log: The Function Nobody Deployed From the Pipeline

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** Code signing for functions, if you want a wall and not only a bell.

**The trap:** The API is called UpdateFunctionCode. The log writes UpdateFunctionCode20150331v2. AWS documents this, and few people read it.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Deploy a test function and look at the name of the event.
