# 43. The Sidecar That Saw the Exit

Which of our services sent data to a new address in the last week, and which entry of the list let them out?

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

Evidence: recorded in our lab. A small proxy of our own, with real connections and real bytes. The services and the addresses outside are programs on one computer. The bytes are random and mean nothing. The clock of the story is ours: one step of the script is an hour or a day. The rows are made by catch/windows.py. The names of services, people, repositories and addresses are invented. Licence: MIT.

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/sidecar-saw-the-exit/)
