# A safe test: From Office Admin to Cloud Owner

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a test role in AWS that may do nothing.
2. Give it to a test user in the directory, from another account.
3. Use it once. Nothing should happen, because the trust did not change.
4. Remove the role in both places.
