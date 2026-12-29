# The log: The User Token That Travelled Too Far

**You need:** A log or a trace with the id of the token and its audience, never the token itself.

**Switch on:** The check of the audience in every service, and a new token for each hop.

**The trap:** A service that does not check writes 200, and nobody sees that something was wrong.

**The cost:** One field more in each trace.

**Does it arrive?** Look at one trace of a customer, and count the services that saw his token.
