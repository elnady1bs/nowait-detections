# A safe test: The Secret Printed in the Build Log

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a test key that opens nothing, and give it to a test job.
2. Print it in the job as it is. You see stars.
3. Print it in base64, and then in two halves.
4. Wait for two alerts, and delete the key.
