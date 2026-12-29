# The log: One Slow Caller, Forty Slow Services

**You need:** A count of attempts for each caller, from the mesh or from the client itself.

**Switch on:** A budget for second attempts in every client, and a limit for each caller inside.

**The trap:** Most logs do not say if a call is the second attempt. The client has to tell it, or the mesh.

**The cost:** A few numbers for each caller and minute.

**Does it arrive?** Stop a test service for ten seconds, and look at the count.
