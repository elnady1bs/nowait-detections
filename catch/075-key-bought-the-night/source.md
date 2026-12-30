# The log: The Key That Bought the Night Shift

**You need:** The calls to the model, with key, address and region. At AWS they are management events in CloudTrail.

**Switch on:** CloudTrail event history is there from the first day. The log with the text of the questions is another one, and it is off until you turn it on.

**The trap:** Read awsRegion. The provider can do the work in another region, and that one stands in additionalEventData.

**The cost:** A line for each call. For the rule one row for each key and day is enough.

**Does it arrive?** Call a model once from a test key in a new region, and find the line.
