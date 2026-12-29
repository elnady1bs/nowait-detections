# The log: The Pod That Asked for the Node's Identity

**You need:** Flows with the name of the pod: from the network plugin or from a sensor on the node.

**Switch on:** A hop limit of 1 for the metadata service, or a network policy. Then most pods get no answer.

**The trap:** AWS writes that VPC flow logs do not record traffic to 169.254.169.254. An empty search there means nothing.

**The cost:** Flows are large. Keep only this destination.

**Does it arrive?** Ask the address from a test pod, and look for the flow.
