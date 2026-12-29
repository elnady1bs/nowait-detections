# The log: The Call Path Nobody Designed

**You need:** A list of calls between services, from the mesh or from traces.

**Switch on:** A network policy for each pair, written from this list. Kubernetes allows every call until a policy selects the pod.

**The trap:** Traces are often only a sample. A single call can be missing.

**The cost:** Keep one line for each pair and day. That is almost nothing.

**Does it arrive?** Call a test service from a new place, and look for the pair.
