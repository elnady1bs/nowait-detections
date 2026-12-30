# One hour, two people: The Error That Told Too Much

Date:            Tester:            Analyst:

| Step | What should happen | What you saw | Minutes |
|---|---|---|---|
| Break something on your own page, from outside | A number, I hope | | |
| Do the same in the test service with debug on | An alert | | |
| Open the help page | Silence | | |
| Turn debug off | No alert any more | | |
| Run before_the_release.py from this folder against the test service | It stops with debug on, and passes with debug off | | |

The one thing that we change this week, and who does it:
