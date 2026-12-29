# Beat this rule: The New Binding to Cluster-Admin

| What gets past | Why | What helps |
|---|---|---|
| He binds to a big role that has no star | The rule knows only cluster-admin and the star. | A list of your own strong roles in the rule. |
| He makes a certificate for the group system:masters | No binding is needed. This group has every right by itself. | Watch who can sign certificates for the cluster. |
| He uses an account that is already an administrator | Nothing changes. | Case 28: the place from which it works. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
