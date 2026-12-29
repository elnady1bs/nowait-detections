# A safe test: The Pod That Asked for the Node's Identity

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster on nodes without rights.
2. Start a pod that opens a connection to the metadata address and closes it.
3. Wait for the alert with the name of the pod.
4. Do it with the network policy on. The alert has to come, too.
