# The log: The Package That Ran at Install

**You need:** A sensor on the build machine: which program connects to which address, and in which step.

**Switch on:** Install without scripts. Since npm 12 this is the default, and older versions have a setting for it.

**The trap:** The lock file says which version you get. It does not say what this version does.

**The cost:** Keep only the connections of this one step.

**Does it arrive?** Install a test package of your own that calls an address of your own.
