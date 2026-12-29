# A safe test: The Call Path Nobody Designed

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Take three test services that run for some days.
2. Let one call another that it never called.
3. Wait for the alert with both names.
4. Do it the next day. The rule is silent, because it learned.
