# 99. The Service That Lived Twenty Seconds

Which services on our computers came over the network just before they started?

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

Evidence: public dataset. OTRF/Security-Datasets at d9d40ef (MIT): one day of the APT29 evaluation and six other recordings. splunk/attack_data at 5950536 (Apache 2.0): the services of ten folders. Cut out by catch/cut_windows_sets.py, which keeps only the fields that the rules and the page read. What stands behind the word powershell in a service is left out. A sentence of ours says what each service is. The rows are made by catch/windows.py. Licence: MIT and Apache 2.0, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/service-lived-twenty-seconds/)
