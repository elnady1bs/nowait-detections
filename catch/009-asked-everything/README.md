# 9. The Key That Asked Everything First

Which keys asked the most different questions in ten minutes, and are they scanners that we know?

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

Evidence: public dataset. splunk/attack_data, T1580, T1526 and T1486: four files, 6,095 events. We counted 6,095 events in windows of ten minutes for each key, with catch/windows.py. That made 1,483 rows. We keep all 27 rows with more than one kind of call, and each 36th of the other 1,456. Key ids are replaced. Licence: Apache 2.0, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/asked-everything/)
