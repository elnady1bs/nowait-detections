#!/usr/bin/env python3
"""Harmless lab: one stolen bot, four places for the signing key. What can the attacker sign during the hour, and what after it?
It is a model on one computer: no GitHub, no cloud, no network. The keys are made here and thrown away. Signatures are real (openssl, EC P-256)."""
import os, subprocess, sys, tempfile

run = lambda *a, **k: subprocess.run(a, capture_output=True, **k)


class Signer:
    """A signing service: it holds the key and looks at who asks. It never gives the key away."""
    def __init__(self, key, rule):
        self.key, self.rule, self.log, self.on = key, rule, [], True

    def sign(self, who, path):
        ok = self.on and self.rule(who); self.log.append((who["ref"], who["approved"], os.path.basename(path), "signed" if ok else "refused"))
        return run("openssl", "dgst", "-sha256", "-sign", self.key, path).stdout if ok else None


def valid(pub, path, sig):
    if not sig: return False
    open(path + ".sig", "wb").write(sig); return run("openssl", "dgst", "-sha256", "-verify", pub, "-signature", path + ".sig", path).returncode == 0


def main():
    d = tempfile.mkdtemp(); key, pub = d + "/key.pem", d + "/pub.pem"
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key); run("openssl", "ec", "-in", key, "-pubout", "-out", pub)
    good, evil, later = d + "/release-1.2.zip", d + "/evil-now.zip", d + "/evil-later.zip"
    for p in (good, evil, later): open(p, "w").write(os.path.basename(p))
    release = {"ref": "refs/heads/main", "env": "release", "approved": True}; probe = {"ref": "refs/heads/probe-1", "env": None, "approved": False}
    rows = []
    # 1 and 2: the key is a secret that the build can read.
    for name, needs_env in (("1 Key in a repository secret", False), ("2 Key in an environment, main only", True)):
        may = lambda who: not needs_env or (who["env"] == "release" and who["ref"] == "refs/heads/main" and who["approved"])
        copy = open(key).read() if may(probe) else None  # the attacker's job reads the secret and takes it home
        def forge(path):
            if not copy: return None
            open(d + "/stolen.pem", "w").write(copy); return run("openssl", "dgst", "-sha256", "-sign", d + "/stolen.pem", path).stdout
        rows.append((name, may(release), valid(pub, evil, forge(evil)), valid(pub, later, forge(later)), "nothing" if copy else "-"))
    # 3 and 4: the key stays in a service.
    for name, rule in (("3 Signing service, trusts any branch", lambda w: True), ("4 Signing service, main and one approval", lambda w: w["ref"] == "refs/heads/main" and w["approved"])):
        s = Signer(key, rule); ok = valid(pub, good, s.sign(release, good)); now = valid(pub, evil, s.sign(probe, evil))
        s.on = "stolen access is cut"; s.rule = (lambda r: lambda w: r(w) and w["ref"] == "refs/heads/main")(rule)
        after = valid(pub, later, s.sign(probe, later)); rows.append((name, ok, now, after, f"{sum(x[3] == 'signed' and x[0] != 'refs/heads/main' for x in s.log)} strange line signed, {sum(x[3] == 'refused' for x in s.log)} refused"))
    print(f"{'Where the key lives':42}{'Own release':13}{'Forged in the hour':20}{'Forged later':14}What the log shows")
    for n, a, b, c, l in rows: print(f"{n:42}{'works' if a else 'BROKEN':13}{'YES' if b else 'no':20}{'YES' if c else 'no':14}{l}")
    return rows


if __name__ == "__main__":
    main()
