# The log: The Secret Printed in the Build Log

**You need:** The text of the build logs, and the fingerprints of all secrets that a runner gets.

**Switch on:** A runner that gives a secret only to the step that needs it.

**The trap:** The runner hides the exact text and nothing else. GitHub says the same, and asks you to register each changed form of a secret.

**The cost:** Reading 90 days once takes some minutes. After that, read each log when the job ends.

**Does it arrive?** Put a test key into a test job, print it in base64, and wait for the hit.
