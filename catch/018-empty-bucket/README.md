# 18. From One Leaked Key to an Empty Bucket

Which key made a list, read files and removed files on the same day?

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

Evidence: synthetic. One chain of sixteen events that we wrote ourselves, and 20 rows of recorded keys from splunk/attack_data. recorded.jsonl has one row for each key and day from the AWS sets in splunk/attack_data, commit 5950536c6392, Apache 2.0. Some of the recorded keys come from attack tests. One of them copied a hundred files, and this rule does not see it. No recorded key did all three steps, so the chain is ours. The order of the steps follows the public Unit 42 report of 2024. The rows are made by catch/windows.py. Licence: MIT, and Apache 2.0 for recorded.jsonl, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/empty-bucket/)
