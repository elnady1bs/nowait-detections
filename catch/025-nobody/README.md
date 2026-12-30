# 25. The Request From Nobody

Which answers does our cluster give to somebody who does not say who he is?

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

Evidence: recorded in our lab. A real Kubernetes API server, v1.38.0, on one machine, without a node and without controllers. Each visitor used its own loopback address, and we wrote a fitting address in its place. People, names and images are invented. closed-list.jsonl is from a second server where only the health checks are open. public.jsonl has seven lines of real scanners from splunk/attack_data, commit 5950536c6392, Apache 2.0, with other addresses. Licence: MIT, and Apache 2.0 for public.jsonl, and the texts are in [OTHER-PEOPLES-DATA.md](../../OTHER-PEOPLES-DATA.md).

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/nobody/)
