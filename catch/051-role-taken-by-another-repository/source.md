# The log: The Cloud Role Taken by Another Repository

**You need:** The event in which the cloud gives out the role, with the subject of the token. In AWS it is AssumeRoleWithWebIdentity.

**Switch on:** A trust rule with the whole name of the repository and of the branch, without a star.

**The trap:** The event says success, and the trust rule was followed. Nobody broke anything.

**The cost:** Few events, one for each release.

**Does it arrive?** Take the role from a test repository, and find the subject in the event.
