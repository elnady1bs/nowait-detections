# 83. The Agent That Opened a Shell

Which programs did our coding agent start outside of its box?

| File | For what |
|---|---|
| [hunt.md](hunt.md) | One question for your own log |
| [rule.yml](rule.yml) | The rule, in Sigma. Look at it again by 2027-06-30 |
| [siem/](siem) | The same rule for Sentinel, Splunk and Elastic. Not run there |
| [events/](events) | The lines that we test it with |
| [triage.md](triage.md) | The first ten minutes after an alert |
| [source.md](source.md) | The log that has to be on |
| [test.md](test.md) | A safe way to make the event happen |
| [noise.md](noise.md) | Honest events that look like it |
| [beat-this-rule.md](beat-this-rule.md) | What gets past it today |
| [card.md](card.md) | An exercise for one hour |
| [history/](history) | The versions that failed |

Evidence: recorded in our lab. Real processes on Linux, with bubblewrap as the box. The programs, the boxes and the numbers of their namespaces are real. We looked: our box does not show the home folder, and the other box shows it. The downloads asked only this computer. The decisions of the agent are written in our script. No model made them. The names of people, companies, services and addresses are invented. Licence: MIT.

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/agent-opened-a-shell/)
