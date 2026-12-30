# 15. Two Countries, and Why It Is Normal

Who moved faster than an airplane last week, and was it only our VPN?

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

Evidence: public dataset. splunk/attack_data, T1110.001: azure_ad_successful_authentication_from_different_ips, and T1185: azure_ad_concurrent_sessions_from_different_ips. We made one row for each change of address, with catch/windows.py. Names and addresses are replaced. Somebody changed the coordinates in the set: one town has two places. So the kilometers show how the rule works, and they are not a measurement. Six lines in own.jsonl are written by us. Licence: Apache 2.0, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/two-countries/)
