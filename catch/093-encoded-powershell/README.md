# 93. The Flag Had Thirty Spellings

Which accounts start PowerShell with a coded command, and what do the commands say?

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

Evidence: public dataset. splunk/attack_data, T1059.001 and T1027. The spellings with two dashes and long dashes are ours, and PowerShell 7.4.6 on Linux accepted them. We kept process starts only, and the fields that the rules read. Very long command lines are cut after 400 characters. Licence: Apache 2.0.

The story is on [No, Wait.](https://nowaitsec.com/catch/encoded-powershell/)
