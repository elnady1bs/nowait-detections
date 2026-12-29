# Beat this rule: The Flag Had Thirty Spellings

| What gets past | Why | What helps |
|---|---|---|
| He types the command in a window that is already open | No new process starts. | Script block logging, event 4104. |
| He sends the text through the input and not as an argument | The command line is only “powershell -”. | Event 4104 again, and an alert on PowerShell without a window. |
| He loads the engine from another program | The name PowerShell appears nowhere. | Look for programs that load System.Management.Automation.dll. |
| He uses the full name of another flag, EncodedArguments | This one codes only the arguments. Without a command it does nothing. | No rule needed. It is our test for silence. |

Do you know one more? Open an issue with one harmless line that should match and does not. We test it, repair the rule and write your name here.
