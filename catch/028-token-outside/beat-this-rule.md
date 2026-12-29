# Beat this rule: The Service Account Seen Outside

| What gets past | Why | What helps |
|---|---|---|
| He uses the token from another pod in the cluster | The address is a pod. | Compare the name in the token with the pod behind the address. |
| He steals an old token that belongs to no pod | The event has no name of a pod. | Find these tokens and replace them. They do not die by themselves. |
| He works from inside the pod | Everything is right. | Case 21 and case 29. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
