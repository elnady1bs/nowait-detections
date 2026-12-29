# Beat this rule: The Request From Nobody

| What gets past | Why | What helps |
|---|---|---|
| He tries with a wrong token | The answer is 401 and there is no name. | A count of 401 answers for each address. |
| He asks the node and not the API server | The node has its own port and its own setting. | Close the port 10250, and turn off nameless access there, too. |
| A page that shares the name of a health check | The rule leaves out everything that begins like this. | Keep the list of open addresses exact. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
