# 85. The Web Page That Changed the Task

What did our agent do after it had read a text from outside, that the person had not asked for?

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

Evidence: recorded in our lab. A small web server and a runner of our own on one computer. The pages were really loaded, also the new address. Where an attacker would write an order for the model, our evidence says only that a sentence was left out. No model read these texts, so we do not say that one was fooled. The decisions of the agent are written in our script. No model made them. No mail left the computer. The clock of the story is ours: one step of the script is an hour or a day. The rows are made by catch/windows.py. The names of people, companies, services and addresses are invented. Licence: MIT.

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/page-changed-the-task/)
