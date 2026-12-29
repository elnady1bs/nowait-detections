# The log: The Admin Route Called From Inside

**You need:** A log of the called service with the caller, the route and the size of the answer.

**Switch on:** The admin route on another port, or a check of the caller in the service itself.

**The trap:** The gateway sees only calls from outside. The strange call never passes it.

**The cost:** One line for each call. Keep only the admin routes for a long time.

**Does it arrive?** Call an admin page of a test service, and look for the field with the route.
