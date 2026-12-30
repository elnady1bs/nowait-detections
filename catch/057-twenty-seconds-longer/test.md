# A safe test: The Build That Took Twenty Seconds Longer

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take a test project and build it ten times.
2. Add a step that calls an address of your own.
3. Wait for the alert, and look at the time of this build.
4. Write twenty new tests, and look at the time again. The alert stays quiet.
