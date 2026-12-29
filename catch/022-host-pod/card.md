# One hour, two people: The Pod That Asked for the Host

Date:            Tester:            Analyst:

| Step | What should happen | What you saw | Minutes |
|---|---|---|---|
| List the namespaces without an audit label | None, or each one has a reason | | |
| Create the test pod in a test namespace | An alert with the namespace and the account | | |
| Put the same pod inside a Deployment | The same alert | | |
| Create an ordinary pod | Silence | | |
| Take the label away | A second alert: somebody changed the namespace | | |

The one thing that we change this week, and who does it:
