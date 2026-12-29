# A safe test: The Call Without a Certificate

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take two test services in the open mode.
2. Call one from a test pod without a sidecar.
3. Wait for the alert with the address.
4. Switch the service to strict and call again. It has to fail.
