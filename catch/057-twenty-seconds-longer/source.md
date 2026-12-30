# The log: The Build That Took Twenty Seconds Longer

**You need:** The addresses that a build calls, from a sensor or a proxy, for all of its steps.

**Switch on:** A build that may call only the addresses on a list. Then a hidden step has nobody to talk to.

**The trap:** The tests of some projects call many addresses. Each project needs its own list. The field that has to arrive is the list of called addresses. The time of the build does not replace it.

**The cost:** A sensor on the build machines. The times cost nothing, and they did not help.

**Does it arrive?** Call a test address in the test step of a test project, and find it.
