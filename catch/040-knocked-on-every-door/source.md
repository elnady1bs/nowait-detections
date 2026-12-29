# The log: The Service That Knocked on Every Door

**You need:** A list of connections with an answer or a refusal, from the network plugin.

**Switch on:** A policy that refuses by default. Then each knock is a refusal, and it is loud.

**The trap:** The network policy of Kubernetes has no log of its own. The plugin has to write it.

**The cost:** Large. Keep one count for each workload and door.

**Does it arrive?** Try a closed port from a test pod, and look for the refusal.
