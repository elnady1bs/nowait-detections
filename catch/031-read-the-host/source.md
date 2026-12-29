# The log: The Container That Read the Host

**You need:** A sensor on the node that sees which files a container opens.

**Switch on:** A rule at the door that refuses mounts of the host, with a short list of exceptions.

**The trap:** Inside the container the path begins with the name of the mount. A search for /etc/shadow does not find /host/etc/shadow.

**The cost:** Opened files are the largest log of all. Keep only the mounts of the host.

**Does it arrive?** Open a file in the folder of the logs from the agent, and look for it.
