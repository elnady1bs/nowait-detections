# The log: From Office Admin to Cloud Owner

**You need:** The audit log of Entra or Microsoft 365, and CloudTrail. Both are needed in one place.

**Switch on:** The user name as the name of the AWS session. Without it, nothing joins the two logs.

**The trap:** The two logs belong to two teams, and often to two SIEMs. Then this rule has no home.

**The cost:** Both logs are small.

**Does it arrive?** Give yourself a test role, use it, and find your name in both logs.
