# The log: The Pod That Asked for the Host

**You need:** The audit log of the API server. Our rule works at the smallest useful level, Metadata.

**Switch on:** At a cloud provider, the audit log is a setting for the cluster, and it is often off. The label on the namespace is a second switch.

**The trap:** Without the label, the annotation is not written. The rule is silent and the dashboard is green.

**The cost:** Level Metadata writes much less than level Request. Reading events are most of the volume, so leave them out first.

**Does it arrive?** Send the test pod below as a real request in a test namespace, and look for the annotation.
