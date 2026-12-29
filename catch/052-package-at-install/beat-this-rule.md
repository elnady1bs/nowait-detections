# Beat this rule: The Package That Ran at Install

| What gets past | Why | What helps |
|---|---|---|
| It waits until the tests load it | The install step is over. | The same rule for the step with the tests. It is harder, because tests really call others. |
| It asks the registry itself for a second package | The registry is allowed. | Packages that are not in the lock file. |
| It works on the computer of a developer | There is no step and no sensor. | The setting without scripts for all, and not only for the build. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
