# The log: The Task That Wakes at Three

**You need:** Event 4698. It has the whole task as text: the programs, the times and the account. The fields that have to arrive are `Command` and `actions`. A task can have up to 32 actions: programs, parts of Windows, and two old kinds. So your parser has to count all of them, and a task with two rings.

**Switch on:** The setting “Audit Other Object Access Events”. It is off by default.

**The trap:** The name of the task is free. One in these recordings sits under Microsoft\Windows and starts a shell.

**The cost:** A few lines for each computer and week.

**Does it arrive?** Make a harmless task on a test computer, and find it.
