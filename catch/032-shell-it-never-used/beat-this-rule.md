# Beat this rule: The Image With a Shell It Never Used

| What gets past | Why | What helps |
|---|---|---|
| He uses the Python that is already there | It is not a shell. | The list of programs for each workload, not only shells. |
| He copies the shell and gives it another name | We look at names. | An alert on each program that was written after the start. |
| He comes through a workload that always has a shell | A shell is normal there. | The command line of the shell, which is always the same in a health check. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
