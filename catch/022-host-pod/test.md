# A safe test: The Pod That Asked for the Host

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a namespace for the test, with the audit label and no enforce label.
2. Create a pod that mounts /tmp of the node and uses an image that does not exist. It is accepted and never starts.
3. Wait for the alert, and write down the minutes.
4. Delete the namespace.
