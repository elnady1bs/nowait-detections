# One page for your manager

**What this is.** Tested questions for our own logs. Each one asks whether an attack that got past a control left a trace that we would notice.

**What we ask for.** One hour for two people for each case, in a test environment. No product and no licence.

| Case | In plain words | What we will know after the hour |
|---|---|---|
| [1](001-key-for-somebody-else) | Somebody makes a cloud key in the name of a colleague | How many people can do that, and whether we notice |
| [22](022-host-pod) | A program asks for the whole computer that it runs on, and gets it | Which rooms of the cluster have no lock |
| [93](093-encoded-powershell) | Somebody hides a command from the person who reads the log | How many attempts our present search does not see |

**What you get back.** For each case one of four words: prevented, alerted, logged only, or no telemetry. “Logged only” means that the proof was there and nobody was told. “No telemetry” means that we could not even prove it.

**What it does not say.** A good result covers this case and not all attacks. The queries for Sentinel, Splunk and Elastic were not run in a real SIEM by us, so the first test in our own is part of the hour.

**One decision for you.** Who owns a missing log when we find one? Without a name, the list stays a list.
