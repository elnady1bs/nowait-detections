# A safe test: The Security Group Opened for Five Minutes

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make an empty security group. No server uses it.
2. Add a rule for 0.0.0.0/0 on port 65000, and take it away after one minute.
3. Wait for the alert, and write down the minutes.
4. Delete the group.
