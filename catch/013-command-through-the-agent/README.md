# 13. The Command Sent Through the Cloud Agent

Which commands did somebody send to our servers through the cloud, and what did they do there?

| File | For what |
|---|---|
| [hunt.md](hunt.md) | One question for your own log |
| [rule.yml](rule.yml) | The rule, in Sigma. Look at it again by 2027-06-29 |
| [siem/](siem) | The same rule for Sentinel, Splunk and Elastic. Not run there |
| [events/](events) | The lines that we test it with |
| [triage.md](triage.md) | The first ten minutes after an alert |
| [source.md](source.md) | The log that has to be on |
| [test.md](test.md) | A safe way to make the event happen |
| [noise.md](noise.md) | Honest events that look like it |
| [beat-this-rule.md](beat-this-rule.md) | What gets past it today |
| [card.md](card.md) | An exercise for one hour |
| [history/](history) | The versions that failed |

Evidence: synthetic. Cloud events and Linux processes that we wrote ourselves, and 17 recorded starts of the real agent on Windows from splunk/attack_data. agent.jsonl is recorded: T1027 and T1059.001 in splunk/attack_data, commit 5950536c6392, Apache 2.0. It shows the noise of the real agent. The other files are ours. The path of the script follows the public Elastic rule. The rows are made by catch/windows.py. Licence: MIT, and Apache 2.0 for agent.jsonl, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/command-through-the-agent/)
