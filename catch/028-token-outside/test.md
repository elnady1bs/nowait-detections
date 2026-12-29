# A safe test: The Service Account Seen Outside

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster and a pod with a small account.
2. Make a token for this pod with kubectl create token, and use it on your own computer for one list.
3. Wait for the alert with the name of the pod.
4. Delete the pod, and try the token again. It has to be refused.
