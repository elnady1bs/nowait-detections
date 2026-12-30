# Beat this rule: The Workflow File in a Pull Request

| What gets past | Why | What helps |
|---|---|---|
| He has the account of somebody in the team | The rule trusts the team. | A second person for each change of the pipeline, also for the team. |
| He changes a package that the pipeline installs | The files of the project stay as they are. | Case 52. |
| He changes the code that the tests load | It is not on our list of files. | No secrets in runs for people from outside. Then it does not matter. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
