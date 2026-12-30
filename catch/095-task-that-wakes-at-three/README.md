# 95. The Task That Wakes at Three

Which scheduled tasks on our servers start a program from an odd folder?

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

Evidence: public dataset. splunk/attack_data at 5950536 (Apache 2.0): T1053.005, ten folders. OTRF/Security-Datasets at d9d40ef (MIT): four recordings. Cut out by catch/cut_windows_sets.py, which keeps only the fields that the rules and the page read. We took the program out of the text of the task and counted all of its actions. We left the arguments out, except one of the desktop of Windows. One task of an attack test had the name of a website for adults, and we wrote another name. In two lines the recording ends before the program. A sentence of ours says what each task is. Licence: Apache 2.0 and MIT, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/task-that-wakes-at-three/)
