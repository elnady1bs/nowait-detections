# Beat this rule: The Admission Webhook That Went Missing

| What gets past | Why | What helps |
|---|---|---|
| He changes the guard with the account that renews certificates | This account is allowed. | Compare the change: only the certificate may be different. |
| He starts his pod in a namespace that the guard always skipped | Nothing changes. | List the exceptions of the guard, and case 22. |
| He changes the rules inside the guard | The configuration stays the same. | The log of the guard itself, and the repository of its rules. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
