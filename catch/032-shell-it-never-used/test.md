# A safe test: The Image With a Shell It Never Used

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test workload that never had a shell.
2. Let it run for two weeks, or tell the counter that it did.
3. Start sh with one harmless command in it.
4. Wait for the alert, and reset the counter.
