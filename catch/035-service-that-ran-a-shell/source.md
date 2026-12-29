# The log: The Service That Ran a Shell

**You need:** A sensor on the node that sees which program starts which, and which one has an open port.

**Switch on:** A service that cannot start other programs: no shell in the image, and a seccomp profile where it fits.

**The trap:** The gateway writes the address of the request, and not the content. The attack was in the content.

**The cost:** Starts of programs are many. Keep only children of programs with an open port.

**Does it arrive?** Make a PDF, and look for the child of the service.
