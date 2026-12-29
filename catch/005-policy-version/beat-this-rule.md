# Beat this rule: The Policy Version That Opened Everything

| What gets past | Why | What helps |
|---|---|---|
| He takes every right on IAM and not on everything | The rule looks for a star alone. | A list of actions that lead to more rights, starting with iam. |
| He allows everything except one thing | NotAction has no star. | Alert on NotAction together with Allow. |
| He writes the policy into the user or role itself | That is PutUserPolicy or PutRolePolicy. | The same check of the text for these two events. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
