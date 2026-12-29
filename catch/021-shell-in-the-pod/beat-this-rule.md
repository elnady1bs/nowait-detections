# Beat this rule: The Shell Inside the Pod

| What gets past | Why | What helps |
|---|---|---|
| He talks to the node and not to the API server | The node opens the shell itself. The API server never hears about it. | Close the port of the node, and watch the processes on it. |
| He starts a new pod with his own program | No running pod was touched. | Case 22. |
| He tries and is refused | The rule wants open doors. | A quiet report of 403 answers, by account. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
