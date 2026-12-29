# A safe test: The Admission Webhook That Went Missing

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster with a test webhook that refuses pods with a certain label.
2. Remove the webhook, and wait for the alert.
3. Put it back with the policy Ignore, stop its server, and create an ordinary pod.
4. Look for the annotation, and put everything back.
