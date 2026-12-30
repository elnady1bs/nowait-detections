# A safe test: The GitOps Commit With No Ticket

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test cluster that follows a test repository.
2. Change a label without a review.
3. Wait for the alert with the commit.
4. Let the robot raise a version. Nothing should happen.
