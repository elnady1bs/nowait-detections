# First rules

This folder is for people who send the first detection rule of their life. Your name stands in the rule, and in the history of this repository.

The article that goes with it: [Your First Rule](https://nowaitsec.com/students/your-first-rule/). A finished example: [root-was-refused](root-was-refused).

## Six steps

You need Python, `pip install pyyaml pysigma`, git, and an account on GitHub.

1. Press **Fork** at the top of this repository, and clone your copy. Then `cd nowait-detections`.
2. Make a branch and your folder: `git checkout -b my-rule`, then `cp -r first-rules/_template first-rules/my-rule`. Give both a better name than `my-rule`.
3. Fill the three files. `rule.yml` is the rule, `events.jsonl` has four events or more, `why.md` has three short answers.
4. Check it: `python3 first-rules/check.py my-rule`. It tells you what is missing. Repair until it says `ready to send`.
5. Run it over events that you did not make: `python3 first-rules/check.py my-rule catch/002-no-second-lock/events/sign-ins.jsonl`. Choose the file that fits your log. Read each hit.
6. `git add first-rules/my-rule`, `git commit -m "First rule: what it finds"`, `git push -u origin my-rule`. Then press **Compare & pull request** on your copy.

Is this your first pull request here? Then the tests on GitHub wait until somebody from this repository lets them run. For your folder they call the same `check.py` that you ran, so you know the answer already.

## What we look at

- The rule fires twice and stays silent twice, on events that you explain.
- `made` is honest: `Synthetic` if you wrote the event, `Recorded in my lab`, or `Public dataset` with the link in `why.md`.
- No event from an employer, a school or a customer. No real name, address or key. The check looks for some of them, and it does not find them all.
- `why.md` says what gets past the rule. A rule without that answer comes back with a question.

A small rule is fine. A rule that we already have is fine for practice, and please do not send it. `python3 catch/catch.py` lists what is here.

Your `rule.yml` and your `why.md` are under the [Detection Rule License 1.1](../LICENSE.Detection.Rules.md), like all rules here. Whoever shares your rule has to keep your name, as you wrote it in `author`. Your `events.jsonl` is under [MIT](../LICENSE), except lines from a public dataset: they keep the licence of the dataset, so write it in `why.md`.

Use a name that you are happy to see here in five years. It does not have to be your full name.
