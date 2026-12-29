# The log: The Policy Version That Opened Everything

**You need:** CloudTrail management events. They are recorded without any setup, and you can search 90 days in Event history.

**Switch on:** Nothing more. Keep requestParameters in your pipeline, because the text of the policy is there.

**The trap:** SetDefaultPolicyVersion says v1 and not what is in v1. You need the policy itself.

**The cost:** The first copy of management events in a trail costs nothing at AWS. Storage and your SIEM cost money.

**Does it arrive?** Make a version of a test policy and search for it in US East (N. Virginia).
