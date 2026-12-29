# The log: The Admission Webhook That Went Missing

**You need:** The audit log of the API server. For these objects use RequestResponse. For pods, Metadata already has the annotations.

**Switch on:** The policy Fail for the guard that matters, and two copies of the guard.

**The trap:** The annotation failed-open is in the code of Kubernetes. We did not find it in the reference of annotations. We saw it in our own recording.

**The cost:** Small.

**Does it arrive?** Send the forbidden test pod once a day. If it comes in, the guard is away.
