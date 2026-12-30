# Beat this rule: The Agent That Opened a Shell

| What gets past | Why | What helps |
|---|---|---|
| Our own box, after somebody gave it more rights | The settings changed for all, so the box is still ours. | Keep the settings in a file that needs a review. |
| It leaves a script in the project, and a person starts it | The agent is not above it any more. | Files that start by themselves can be read in the box and not written. |
| It does the harm in the box | The box may read the project and reach the network. | A box without the network, or with a short list of addresses. Case 43. |
| It speaks to a service outside that starts the program | The service is above it. | Do not put the socket of such a service into the box. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
