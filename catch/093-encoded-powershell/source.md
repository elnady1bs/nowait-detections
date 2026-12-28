# The log: The Flag Had Thirty Spellings

**You need:** Process starts with the whole command line: Sysmon event 1, or Security event 4688.

**Switch on:** For 4688, the command line is a separate setting. It is off by default.

**The trap:** Command lines can hold passwords. Decide who may read them before you collect them.

**The cost:** Process events are among the largest logs of Windows. Start with servers and with the computers of administrators.

**Does it arrive?** Run the harmless command below on one computer, and search for it by the word in the decoded text.
