# A safe test: The Request From Nobody

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster without data.
2. Ask for /version and for the list of pods, without a token.
3. The first has to work, the second has to be refused, and no alert comes.
4. Bind a small role to system:unauthenticated, ask again, wait for the alert, and remove it.
