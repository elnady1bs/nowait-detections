# Beat this rule: The Pipeline Token Used After the Job

| What gets past | Why | What helps |
|---|---|---|
| He uses the token while the job is running | The job is not over yet. | A second address, case 28. Or give the token to one step only. |
| He makes a new key with the token | The new key has no job. | New keys that were made by a pipeline, case 47. |
| The runner does not write when the job ended | Without an end there is no after. | A job without an end after six hours is an alert of its own. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
