# A safe test: One Slow Caller, Forty Slow Services

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test service with a small limit of its own.
2. Let one test client ask it without a pause, for ten seconds.
3. Wait for the alert with the name of the client.
4. Give the client a budget, and do it again. The service stays alive.
