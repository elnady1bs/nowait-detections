# The log: The Tag That Moved Under the Pipeline

**You need:** The log of each run with the name of the action and the commit behind it.

**Switch on:** A lockfile for the workflows, or the full commit id in each line. GitHub has a setting that demands the one or the other.

**The trap:** The page of the action shows a version, for example v4. It does not show that v4 was another commit an hour ago.

**The cost:** Pinned ids get old. A bot has to propose new ones, and a person has to read them.

**Does it arrive?** Move a tag in a test repository of your own, run the workflow twice, and compare the two commits.
