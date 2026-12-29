# The log: The Command Sent Through the Cloud Agent

**You need:** CloudTrail management events, and process starts with the whole command line from the server.

**Switch on:** The output of commands, sent to a bucket or to a log group. Then you have the answer too.

**The trap:** CloudTrail writes HIDDEN_DUE_TO_SECURITY_REASONS in the place of the command. That is not an error in your pipeline.

**The cost:** Process starts are large. Begin with the servers that the agent can reach.

**Does it arrive?** Send the command “whoami” to a test server, and find its id in both logs.
