# The log: The Replication Nobody Scheduled

**You need:** Event 4662 on the domain controllers, and event 4624 with the same logon. The address is the field that has to arrive.

**Switch on:** A rule for the audit on the top of the domain. Without it event 4662 is silent.

**The trap:** The name can be the right one. In one recording it is the account of the domain controller itself.

**The cost:** Event 4662 is large. Keep only the lines with the two rights.

**Does it arrive?** Ask for the replication of one test account in a test domain.
