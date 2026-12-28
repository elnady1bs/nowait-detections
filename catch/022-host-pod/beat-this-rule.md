# Beat this rule: The Pod That Asked for the Host

| What gets past | Why | What helps |
|---|---|---|
| A namespace without the label | No label, no annotation. | A nightly list of namespaces without it. An alert when somebody takes the label away. |
| An exempt user or namespace | The API server does not judge them at all. It writes the annotation “exempt” instead. | Look for that annotation, and keep the list of exempt names very short. |
| A pod that never passes the API server | Somebody who is on the node can put a file into the folder for static pods. | Watch that folder on the node. |
| A refused try | The rule wants accepted requests. | A quiet report of 403 answers, by account. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
