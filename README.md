# No, Wait. detections

Rules and scripts that go with the articles on No, Wait. Each path adds one pack.

## Pack 1: The Repo That Hacked the Developer

| File | What it does | State |
|---|---|---|
| `hunting/find_agent_traps.py` | Reads every branch of your repositories and lists files that make an agent or an editor run a command. Never checks out, never runs anything | Unit tests |
| `ir/triage_host.sh` | Read-only look at one Linux or Mac before you revoke a token | Unit tests |
| `sigma/*.yml` | Three rules: script from a settings folder, runtime from a hidden home folder, token monitor files | Tested with sample events, not on live data yet |
| `kql/*.kql` | The same ideas for Defender XDR and Sentinel | Not tested yet |
| `lab/agent-trap/` | Harmless lab: does a repository hook run, and can it read a key? | Run on 28 December 2026, results in the folder |

```sh
python3 hunting/find_agent_traps.py ~/code
sh ir/triage_host.sh
```

Run the tests: `pip install pysigma pyyaml pytest` and then `python3 -m pytest -q`.

## Pack 2: The Email Copilot Obeyed

| File | What it does | State |
|---|---|---|
| `hunting/find_outside_links.py` | Lists outside addresses inside Office files, and marks the ones that load without a click | Unit tests |
| `hunting/copilot_reads.py` | Reads a Purview audit export and shows the Copilot questions worth a look | Unit tests with sample records, not on a live export yet |
| `kql/copilot_*.kql`, `kql/mail_copies_everywhere.kql` | Trap file read, hidden order seen, reads above normal, and who else got the mail | Not tested yet |
| `lab/assistant-exit/` | Harmless lab: seven situations, which one lets the data out? Real browser, no AI model | Run on 28 December 2026, results in the folder |

```sh
python3 hunting/find_outside_links.py ~/Documents --ours example.com
python3 hunting/copilot_reads.py export.csv --canary "Payroll 2027 plan.docx"
```

## Pack 3: The Build That Stole Your Cloud

| File | What it does | State |
|---|---|---|
| `hunting/build_reach.py` | Lists the build jobs, on every branch, that hold secrets or a cloud token with no environment in front | Unit tests |
| `hunting/aws_trust_check.py` | Tries a list of visitors against an AWS role that trusts GitHub, and shows who gets in. Knows the old and the new subject format | Unit tests, no live account yet |
| `hunting/bot_new_email.py` | Finds commits of a bot with an address that the default branch has never seen | Unit tests |
| `lab/build-keys/` | Harmless model: one stolen bot, four places for the signing key. Real signatures, no GitHub and no cloud | Run on 28 December 2026, results in the folder |

```sh
python3 hunting/build_reach.py ~/code/shop --new
python3 hunting/aws_trust_check.py trust.json --repo acme/shop --environment production
python3 hunting/bot_new_email.py ~/code/shop --name bot
```

These need `pip install pyyaml` for the first script.

## Found a false alert or a gap?

Open an issue with the event, without names or addresses of your company. If your fix ships, your name goes next to it.

## License

Sigma rules: [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Everything else: MIT.
