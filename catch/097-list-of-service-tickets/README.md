# 97. The Shopping List of Service Tickets

Did anybody ask for a ticket for an account that no program uses?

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

Evidence: public dataset. splunk/attack_data at 5950536 (Apache 2.0): T1558.003, three folders, and ordinary tickets from three other folders. Cut out by catch/cut_windows_sets.py, which keeps only the fields that the rules and the page read. The thirty service accounts were made for the attack test. We call one of them the trap. Two groups of lines are the recorded tickets, changed by us. In “the same list, with AES” we changed the encryption and the day. In “one account each day” we changed only the day. The tickets with RC4 are thirty from a test domain, all for the same service. We took the first sixty ordinary tickets of each folder. The rows are made by catch/windows.py. Licence: Apache 2.0, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/list-of-service-tickets/)
