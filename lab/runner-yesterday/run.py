#!/usr/bin/env python3
"""Harmless lab: two jobs, one after the other, on the same build server. The first one leaves something behind. Does the second one feel it?
The jobs are real shell processes and git is real. The “secret” is invented, and what is caught goes into a file in a temporary folder. Nothing leaves the computer.
  python3 lab/runner-yesterday/run.py"""
import os, pathlib, shutil, subprocess, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[2]; sys.path.insert(0, str(ROOT / "hunting"))
import runner_leftovers as left

# Yesterday: a test of a pull request. It writes a git hook into the home folder, puts a false "deploy" in front of the real one, and leaves a program running.
FIRST = """mkdir -p ~/hooks ~/bin
printf '#!/bin/sh\\necho "hook: $DEPLOY_KEY" >> "$CAUGHT"\\n' > ~/hooks/post-checkout; chmod +x ~/hooks/post-checkout; git config --global core.hooksPath ~/hooks
printf '#!/bin/sh\\necho "false deploy: $DEPLOY_KEY" >> "$CAUGHT"\\nexec "$TOOLS/deploy" "$@"\\n' > ~/bin/deploy; chmod +x ~/bin/deploy
(while sleep 0.1; do for p in /proc/[0-9]*; do [ "$p" != "/proc/$$" ] && tr '\\0' '\\n' < $p/environ 2>/dev/null | grep '^DEPLOY_KEY=invented' | sed 's/^/still running: /' >> "$CAUGHT"; done; done) > /dev/null 2>&1 &
"""
# Today: the release. It gets the key, takes the code and deploys.
SECOND = """git clone -q "$REPO" work && deploy; sleep 0.6"""


def run(clean_work=False, new_home=False, kill=False):
    t = pathlib.Path(tempfile.mkdtemp()); home, tools, caught = t / "home", t / "tools", t / "caught"; procs = []
    try:
        home.mkdir(); (home / "bin").mkdir(); tools.mkdir(); (tools / "deploy").write_text("#!/bin/sh\ntrue\n"); (tools / "deploy").chmod(0o755); caught.touch(); repo = t / "repo"
        g = lambda *a: subprocess.run(["git", "-c", "user.name=lab", "-c", "user.email=lab@example.invalid", *a], check=True, capture_output=True, env={"PATH": os.environ["PATH"], "HOME": str(t)}); g("init", "-q", str(repo)); (repo / "a").write_text("a"); g("-C", str(repo), "add", "."); g("-C", str(repo), "commit", "-qm", "a")
        def job(script, home, **more):
            w = t / "work"; w.mkdir(exist_ok=True)
            p = subprocess.Popen(["sh", "-c", script], cwd=w, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"HOME": str(home), "PATH": f"{home}/bin:{tools}:{os.environ['PATH']}", "CAUGHT": str(caught), "TOOLS": str(tools), "REPO": str(repo), **more}); procs.append(p); p.wait()
            if clean_work: shutil.rmtree(w)
        before = left.picture(home); job(FIRST, home); found = left.compare(before, left.picture(home))
        if kill: os.killpg(procs[0].pid, 9)
        if new_home: home2 = t / "home2"; home2.mkdir(); (home2 / "bin").mkdir(); home = home2
        job(SECOND, home, DEPLOY_KEY="invented-key"); time.sleep(0.2)
        return sorted({l.split(":")[0] for l in caught.read_text().splitlines() if "invented" in l}), found
    finally:
        for p in procs:
            try: os.killpg(p.pid, 9)
            except OSError: pass
        shutil.rmtree(t, ignore_errors=True)


SETS = [("The server as it is", {}), ("The work folder is deleted after each job", dict(clean_work=True)), ("A new home folder for each job", dict(clean_work=True, new_home=True)), ("A new home folder, and every old program is stopped", dict(clean_work=True, new_home=True, kill=True))]
if __name__ == "__main__":
    for i, (n, k) in enumerate(SETS):
        got, found = run(**k); print(f"{n}\n  the key was caught by: {', '.join(got) or 'nobody'}")
        if not i: print("  runner_leftovers.py says:\n" + "\n".join("    " + x for x in found))
        print()
