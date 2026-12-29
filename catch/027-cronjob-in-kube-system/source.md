# The log: The CronJob in kube-system

**You need:** The audit log of the API server. For CronJobs it needs the level RequestResponse, because a change alone does not have the image.

**Switch on:** A rule at the door that allows images only from your own registry.

**The trap:** Nobody reads kube-system. Everybody thinks that it belongs to the cloud provider.

**The cost:** Small.

**Does it arrive?** Change the hour of a test job and look for the image in the event.
