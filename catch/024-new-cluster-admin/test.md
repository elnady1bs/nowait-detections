# A safe test: The New Binding to Cluster-Admin

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster.
2. Bind a test account without a token to cluster-admin.
3. Wait for the alert, and write down the minutes.
4. Add a second name to the same binding. The alert has to come again. Then remove it.
