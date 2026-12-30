# 94. The Log That Said It Was Empty

Which computers had a log that somebody cleared in the last 90 days?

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

Evidence: public dataset. splunk/attack_data at 5950536 (Apache 2.0): T1070.001, three folders. OTRF/Security-Datasets at d9d40ef (MIT): ten recordings that begin with a cleared log. Cut out by catch/cut_windows_sets.py, which keeps only the fields that the rules and the page read. The lines of the attack tests are from the first one. In the second one the researchers cleared the logs before they started. We left out what stands behind the name of the program in three commands. A sentence of ours says which is which. Licence: Apache 2.0 and MIT, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/log-said-it-was-empty/)
