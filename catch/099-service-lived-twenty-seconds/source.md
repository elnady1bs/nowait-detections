# The log: The Service That Lived Twenty Seconds

**You need:** Event 7045 from the System log, and event 5145 for the share. The second one is the log that is often missing, and without it a renamed tool looks like a product.

**Switch on:** The setting “Audit Detailed File Share”. It writes a lot, so take only ADMIN$ and C$.

**The trap:** The honest tool of the administrators does the same. The address is the difference.

**The cost:** 7045 is small. 5145 is large without a filter.

**Does it arrive?** Use PsExec from one test computer to another, and find both lines.
