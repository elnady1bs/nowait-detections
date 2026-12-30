# A safe test: From One Maintainer to Production

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a test package and a small registry, or use a scope of your own.
2. Publish a version without a tag in the source.
3. Build with it, and wait for the alert.
4. Set a waiting time of three days, and try again. The build does not take it.
