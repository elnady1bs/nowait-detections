# The log: The New Binding to Cluster-Admin

**You need:** The audit log of the API server. For the objects of RBAC it needs the level RequestResponse.

**Switch on:** At a cloud provider, the audit log is a setting for the cluster, and it is often off.

**The trap:** At level Metadata the log says that a binding was made, and not to which role.

**The cost:** Small. Bindings change a few times a week.

**Does it arrive?** Make a binding to the role view and look for the name of the role in the event.
