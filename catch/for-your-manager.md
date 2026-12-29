# One page for your manager

**What this is.** Tested questions for our own logs. Each one asks whether an attack that got past a control left a trace that we would notice.

**What we ask for.** One hour for two people for each case, in a test environment. No product and no licence.

| Case | In plain words | What we will know after the hour |
|---|---|---|
| [1](001-key-for-somebody-else) | Somebody makes a cloud key in the name of a colleague | How many people can do that, and whether we notice |
| [2](002-no-second-lock) | Somebody enters the cloud console with only a password | Who still has no second lock |
| [3](003-stop-logging) | Somebody switches off the record of what happens in the cloud | Whether we notice, and who is able to do it |
| [4](004-root-woke-up) | Somebody uses the account that stands above all rules | Who opens the safe, and whether two people know |
| [5](005-policy-version) | A list of rights quietly becomes “everything” | Whether we read what changed or only that it changed |
| [6](006-snapshot-for-a-stranger) | A copy of a disk is given to another company | Which outsiders can read our disks today |
| [7](007-five-minutes) | A door to the internet is open for five minutes | Whether a door that is closed again is still found |
| [9](009-asked-everything) | A key asks everything that it can ask | Which keys are our own scanners, and which are not |
| [10](010-second-password) | A program gets a second password that nobody asked for | Which programs can read all mail, and who can open them |
| [11](011-phone-kept-asking) | A phone asks again and again until the person says yes | Whose password is already known to somebody |
| [17](017-not-from-the-pipeline) | Code is changed by hand, past the review | How many people can do that |
| [22](022-host-pod) | A program asks for the whole computer that it runs on, and gets it | Which rooms of the cluster have no lock |
| [93](093-encoded-powershell) | Somebody hides a command from the person who reads the log | How many attempts our present search does not see |

**What you get back.** For each case one of four words: prevented, alerted, logged only, or no telemetry. “Logged only” means that the proof was there and nobody was told. “No telemetry” means that we could not even prove it.

**What it does not say.** A good result covers this case and not all attacks. The queries for Sentinel, Splunk and Elastic were not run in a real SIEM by us, so the first test in our own is part of the hour.

**One decision for you.** Who owns a missing log when we find one? Without a name, the list stays a list.
