# 33. From a Stolen Kubeconfig to a Miner

Which new workloads of the last 30 days run an image that nobody used before, and from which address were they started?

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

Evidence: recorded in our lab. A real Kubernetes API server, v1.38.0, on one machine, without a node and without controllers. The certificates are real and live in a test cluster. No image was pulled and no miner ran: harmless loops took the place of the programs. We measured the part of the time that a loop used the processor. The time that it waited for its turn is left out, because this computer had other work. One second plays the part of one minute. The two rows in own.jsonl are ours: we changed the address. The names of services, people and images are invented. Licence: MIT.

The rule, its earlier versions, the queries and the texts in this folder are under the [Detection Rule License 1.1](../../LICENSE.Detection.Rules.md). The licence after “Evidence” is only for the log lines.

The story is on [No, Wait.](https://nowaitsec.com/catch/kubeconfig-to-miner/)
