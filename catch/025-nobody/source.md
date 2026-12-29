# The log: The Request From Nobody

**You need:** The audit log of the API server.

**Switch on:** The list of open addresses in the settings of the API server. It is stable since version 1.34.

**The trap:** With a wrong token the user field is empty, and the event has the stage ResponseStarted. A rule that waits for ResponseComplete does not see it.

**The cost:** Health checks are the largest part. Leave them out before you store them.

**Does it arrive?** Ask your test cluster for /version without a token, and look for the line.
