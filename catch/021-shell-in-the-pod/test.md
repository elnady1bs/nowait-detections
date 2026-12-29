# A safe test: The Shell Inside the Pod

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a test pod in a test namespace.
2. Open a shell with kubectl exec, from your own account.
3. Wait for the alert, and close the shell.
4. Do the same with kubectl attach and with kubectl debug.
