# 98. The Replication Nobody Scheduled

From which addresses did somebody ask for a copy of our directory?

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

Evidence: public dataset. splunk/attack_data at 5950536 (Apache 2.0): T1003.006, two folders. OTRF/Security-Datasets at d9d40ef (MIT): two recordings, and both days of the APT29 evaluation. Cut out by catch/cut_windows_sets.py, which keeps only the fields that the rules and the page read. We translated the ids of the two rights into words. The list of controllers has one address. The rows are made by catch/windows.py. Licence: Apache 2.0 and MIT, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/replication-nobody-planned/)
