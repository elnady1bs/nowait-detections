# A safe test: The CronJob in kube-system

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster.
2. Make a CronJob in kube-system with a harmless image that you never used, and suspend it at once.
3. Wait for the alert with the name of the image.
4. Delete the job.
