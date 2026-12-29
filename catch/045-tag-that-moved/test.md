# A safe test: The Tag That Moved Under the Pipeline

Only in a test environment, and with a yes from its owner. We have not run these steps in a company.

1. Make a test action in a repository of your own, with a tag.
2. Use it once by the tag and once by the commit.
3. Move the tag to a harmless new commit, and run both again.
4. The first one takes the new code. The second one does not.
