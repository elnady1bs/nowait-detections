# The log: The Message Nobody Produced

**You need:** A line of the producer for each message: the id from the queue and a fingerprint of the content.

**Switch on:** One account for each service at the queue, with the right to write only where it has to.

**The trap:** The trace is inside the message, and the writer chooses it. It is a help and not a proof.

**The cost:** One short line for each message.

**Does it arrive?** Send one test message, and find its id in both logs.
