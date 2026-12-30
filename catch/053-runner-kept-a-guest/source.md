# The log: The Runner That Kept a Guest

**You need:** A sensor or a small script that lists programs when a job begins: path, start time, and which job it belongs to.

**Switch on:** A new machine for each job. GitHub calls this an ephemeral runner, and its own hosted machines work like this.

**The trap:** Many runners stop the programs of a job when it ends. A program that takes itself out of the group stays.

**The cost:** A list with ten lines for each job.

**Does it arrive?** Leave a harmless program behind in a test job, and look for it in the next one.
