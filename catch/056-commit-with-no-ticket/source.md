# The log: The GitOps Commit With No Ticket

**You need:** The log of the controller with each commit and its changed lines, and the log of reviews with the same id. Without the changed lines the rule is silent.

**Switch on:** A rule that the main branch takes nothing without a second person, and a robot that may only change one kind of line.

**The trap:** The controller asks if the change is in the repository. It never asks who said yes.

**The cost:** One line for each commit. That is little.

**Does it arrive?** Push a harmless change without a review in a test repository, and wait.
