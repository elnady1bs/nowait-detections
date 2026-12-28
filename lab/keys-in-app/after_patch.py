#!/usr/bin/env python3
"""Harmless lab, part two: the hole is closed. Is the stranger gone? He had time to write one line, his own SSH key, and now he comes back through the front door.

  sudo python3 lab/keys-in-app/after_patch.py        needs Linux, root and an installed sshd. It starts its own sshd on 127.0.0.1, with files in a temporary folder, and removes them at the end.

The account that people use on the server is played by "nobody", the separate user of the program by "daemon". No file of these accounts is touched, and nobody gets a shell: we only ask if sshd lets the key in.
"""
import os, pathlib, pwd, shutil, socket, subprocess, sys, tempfile, time

PERSON, APP = "nobody", "daemon"; SSHD = shutil.which("sshd") or "/usr/sbin/sshd"
SETS = [  # name, who runs the program, where sshd looks for keys, is the server built new after the hole is closed
    ("1 The program runs under the account that people use", PERSON, "home", False), ("2 The program has its own user", APP, "home", False),
    ("3 Number 1, but keys lie in a folder of root", PERSON, "root", False), ("4 Number 1, and the server is built new", PERSON, "home", True)]


def write_as(user, path, text):
    """The stranger works inside the program, so he can do what the user of the program can do."""
    u = pwd.getpwnam(user); code = "import sys,pathlib; p=pathlib.Path(sys.argv[1]); p.open('a').write(sys.argv[2])"
    return subprocess.run([sys.executable, "-I", "-c", code, str(path), text], user=u.pw_uid, group=u.pw_gid, extra_groups=[], capture_output=True, cwd="/").returncode == 0


def one(name, runs_as, where, rebuild):
    d = pathlib.Path(tempfile.mkdtemp(prefix="after-")); d.chmod(0o755); u = pwd.getpwnam(PERSON); srv = None
    try:
        home, etc = d / "home/.ssh", d / "etc"
        def image():  # the server as we built it: one honest key in it
            home.mkdir(parents=True); etc.mkdir(exist_ok=True)
            for f, o in ((home / "authorized_keys", u.pw_uid), (etc / "keys", 0)): f.write_text((d / "honest.pub").read_text()); f.chmod(0o600 if o else 0o644); os.chown(f, o, 0 if not o else u.pw_gid)
            os.chown(home, u.pw_uid, u.pw_gid); home.chmod(0o700)
        for k in ("honest", "stranger", "host"): subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", str(d / k)], check=True)
        image(); line = (d / "stranger.pub").read_text()
        wrote = write_as(runs_as, home / "authorized_keys", line); root = write_as(runs_as, etc / "keys", line)
        # Now the hole is closed: the new version of the program runs. In number 4 we also throw the old disk away.
        if rebuild: shutil.rmtree(d / "home"); shutil.rmtree(etc); image()
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        conf = d / "sshd_config"; conf.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d / 'host'}\nPidFile {d / 'pid'}\nAuthorizedKeysFile {home / 'authorized_keys' if where == 'home' else etc / 'keys'}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nAllowUsers {PERSON}\nForceCommand internal-sftp\n")
        pathlib.Path("/run/sshd").mkdir(exist_ok=True); srv = subprocess.Popen([SSHD, "-D", "-e", "-f", str(conf)], stderr=subprocess.DEVNULL)
        for _ in range(50):
            try: socket.create_connection(("127.0.0.1", port), 0.2).close(); break
            except OSError: time.sleep(0.1)
        def opens(key): return "Authenticated to" in subprocess.run(["ssh", "-v", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-i", str(d / key), "-p", str(port), "-s", f"{PERSON}@127.0.0.1", "sftp"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20).stderr
        if not opens("honest"): raise RuntimeError("the honest key does not work, so the test says nothing")
        return name, "yes" if wrote or root else "no", "YES" if opens("stranger") else "no"
    finally:
        if srv: srv.terminate(); srv.wait()
        shutil.rmtree(d, ignore_errors=True)


def run(): return [one(*s) for s in SETS]


if __name__ == "__main__":
    if os.geteuid() or not os.path.exists(SSHD): sys.exit("This part needs root and an installed sshd.")
    print(f"{'Server':<56}{'Could write his key':<22}He comes in after the patch")
    for n, w, i in run(): print(f"{n:<56}{w:<22}{i}")
