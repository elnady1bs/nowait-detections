# The first ten minutes: The Workflow File in a Pull Request

1. Did the pipeline run with this change? Stop it.
2. Which secrets could this run read?
3. What do the new lines do? Read them, do not run them.
4. Has the same account other pull requests, also in other projects?
5. Change the secrets, if the run had any.
