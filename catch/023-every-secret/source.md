# The log: The Account That Listed Every Secret

**You need:** The audit log of the API server. Level Metadata is enough, and for secrets it is also the right one.

**Switch on:** At a cloud provider, the audit log is a setting for the cluster, and it is often off.

**The trap:** A higher level writes the secrets into the log. Never use Request or RequestResponse for them.

**The cost:** Small at level Metadata.

**Does it arrive?** List the secrets of a test cluster and look for a line without a namespace.
