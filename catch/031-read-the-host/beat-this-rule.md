# Beat this rule: The Container That Read the Host

| What gets past | Why | What helps |
|---|---|---|
| He stays in the folder that the workload always reads | The folder is known. | What is in these logs? Take secrets out of them. |
| He breaks out through the kernel | No mount is used. | Updates of the kernel, and a second wall for strange workloads. |
| He asks the runtime through its socket | One file, and then everything. | Never mount the socket. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
