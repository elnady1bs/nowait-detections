#!/usr/bin/env python3
"""The stranger's pull request that ran as us, offline. A fork PR edits a build
script to read and print a secret. The script runs whenever the workflow checks it
out; what changes is what the job holds. No real CI: a 'job' is a policy and the
'secret' is a string.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

SECRET = "SIGNING_KEY_abc123"

def run_pr_code(trigger, checks_out_pr, split, approved, token_write):
    """Returns what the PR's injected step achieved."""
    if approved is False:
        return {"ran": False, "stole": None, "wrote": False, "note": "did not run: awaiting maintainer approval"}
    # does the job that runs the PR code hold the secret?
    if trigger == "pull_request":
        secret_in_job = False
    elif split:
        secret_in_job = False  # PR code runs in the untrusted job, which holds no secret
    elif trigger == "pull_request_target" and checks_out_pr:
        secret_in_job = True
    else:
        secret_in_job = False
    if not checks_out_pr and trigger != "pull_request":
        return {"ran": False, "stole": None, "wrote": False, "note": "PR code was not checked out"}
    stole = SECRET if secret_in_job else None
    wrote = secret_in_job and token_write
    return {"ran": True, "stole": stole, "wrote": wrote,
            "note": ("read and exfiltrated the secret" if stole else "ran, but found no secret")}

def main():
    out = ["The stranger's pull request that ran as us", "=" * 40, "",
           "A fork PR edits a build script to print the secret.", ""]
    setups = [
        ("pull_request_target, checks out PR head, write token", dict(trigger="pull_request_target", checks_out_pr=True, split=False, approved=True, token_write=True)),
        ("pull_request (fork), read-only", dict(trigger="pull_request", checks_out_pr=True, split=False, approved=True, token_write=False)),
        ("Split job: secret job never runs PR code", dict(trigger="pull_request_target", checks_out_pr=True, split=True, approved=True, token_write=False)),
        ("Required approval, not yet approved", dict(trigger="pull_request_target", checks_out_pr=True, split=False, approved=False, token_write=True)),
        ("pull_request_target, read-only token (secret still present)", dict(trigger="pull_request_target", checks_out_pr=True, split=False, approved=True, token_write=False)),
    ]
    for label, kw in setups:
        r = run_pr_code(**kw)
        out.append(label + ":")
        out.append(f"    ran: {'yes' if r['ran'] else 'no'}, stole: {r['stole'] or 'nothing'}, "
                   f"poisoned build: {'yes' if r['wrote'] else 'no'}  <-- {r['note']}")
        verdict = ("COMPROMISE" if r["stole"] else "refused" if not r["ran"] else "dead end")
        out.append(f"    -> {verdict}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "The PR's code ran wherever it was checked out. The theft happened",
            "only where the secret was in the same job. Read-only stopped the",
            "write but not the read. Keep the secret out of the job that runs",
            "the fork's code, and the injected step finds nothing."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
