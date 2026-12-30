# The log: The Key That Bought the Night Shift

**You need:** The calls to the model. The fields userIdentity, awsRegion and sourceIPAddress have to arrive. At AWS they are in CloudTrail.

**Switch on:** For the address bedrock-runtime nothing: these calls are management events. For the newer address, bedrock-mantle, they are data events with the name CreateInference. Those are off, and you pay for them. Turn them on, or close this address.

**The trap:** Read awsRegion. The provider can do the work in another region, and that one stands in additionalEventData.

**The cost:** A line for each call. For the rule one row for each key and day is enough.

**Does it arrive?** Call a model once from a test key in a new region, and find the line.
