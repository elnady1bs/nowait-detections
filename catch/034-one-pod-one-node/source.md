# The log: One Pod, One Node, Every Namespace

**You need:** The audit log at level Metadata for secrets, and a sensor that sees which files pods open.

**Switch on:** No mounts of the host in ordinary pods. Then the chain has no first step.

**The trap:** Kubernetes lets a node read the secrets of its own pods. For the server the thief does what a node does.

**The cost:** The audit log you have. The sensor is the price.

**Does it arrive?** Restart a test node and count the secrets that it reads.
