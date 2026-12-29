# The log: The Shell Inside the Pod

**You need:** The audit log of the API server. Level Metadata is enough.

**Switch on:** At a cloud provider, the audit log is a setting for the cluster, and it is often off.

**The trap:** The log has the first command and nothing that was typed after it. A rule of the audit policy for pods does not cover pods/exec.

**The cost:** Small. People do not open many shells.

**Does it arrive?** Open a shell in a test pod and look for its name in the audit log.
