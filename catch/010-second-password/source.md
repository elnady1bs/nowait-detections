# The log: The App That Got a Second Password

**You need:** The audit log of Entra, or the unified audit log of Microsoft 365. Both have the change.

**Switch on:** Send the audit log and the sign-in log for service principals to your SIEM. The second one is a separate category.

**The trap:** The name of the operation has a long dash and a space at its end. A search that you type by hand finds nothing.

**The cost:** Audit logs are small. The sign-in log for service principals is large.

**Does it arrive?** Add a secret to a test app and search by the name of the app.
