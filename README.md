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

Run the tests: `pip install pysigma pytest` and then `python3 -m pytest -q`.

## Found a false alert or a gap?

Open an issue with the event, without names or addresses of your company. If your fix ships, your name goes next to it.

## License

Sigma rules: [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Everything else: MIT.
