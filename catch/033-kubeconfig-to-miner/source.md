# The log: From a Stolen Kubeconfig to a Miner

**You need:** The audit log of the API server with the level RequestResponse for workloads, and one reading of the processor for each minute.

**Switch on:** Logins that end after some hours, through your identity provider. Then the file is worth less.

**The trap:** Kubernetes writes the fingerprint of the certificate into the event as credential-id. Many parsers drop it.

**The cost:** Readings of the processor are small. You probably have them already, in another team.

**Does it arrive?** Start a test workload, and find its name in both sources.
