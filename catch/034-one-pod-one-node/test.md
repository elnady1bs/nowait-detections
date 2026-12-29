# A safe test: One Pod, One Node, Every Namespace

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster with one test node.
2. Put the word FAKE into a file in a folder kubelet/pki of a test disk, and open it from a test pod.
3. Send one refused request with a test certificate for a node from another address.
4. Wait for the alert, and remove all of it.
