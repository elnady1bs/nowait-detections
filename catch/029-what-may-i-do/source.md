# The log: The Pod That Asked What It May Do

**You need:** The audit log of the API server. Level Metadata is enough for the count.

**Switch on:** At a cloud provider, the audit log is a setting for the cluster, and it is often off.

**The trap:** Every account may ask about itself. Nobody can take this right away without breaking tools.

**The cost:** Small, if you keep only these requests and the lists.

**Does it arrive?** Run kubectl auth can-i --list once, and look for the line.
