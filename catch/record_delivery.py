#!/usr/bin/env python3
"""Records the evidence for cases 43 to 52: what leaves the house, one request through seven services, and the road from a commit to production. Nothing leaves the computer.

  python3 catch/record_delivery.py [43 44 ... 52]

Needs git (45, 48, 49), npm and strace (52), and pip install pyjwt cryptography (50, 51).
There is no GitHub here. A small platform of our own keeps the repositories, the runs and the rules, and writes the log. The commits, tags, pushes, tokens, connections and bytes are real. The clock of 43 and of 46 to 51 is ours: a day or an hour is one step of the script. The names are invented."""
import base64, contextlib, fnmatch, hashlib, http.client, http.server, io, json, os, pathlib, re, secrets, socket, sqlite3, subprocess, sys, tarfile, tempfile, threading, time, urllib.parse
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import make_rows
from record_services import IP, NAME, Service, call, iso, save, seen
DAY = 86400; T0 = 1790841600  # Thursday, 1 October 2026, 08:00 UTC, on the clock of the story
at = lambda day=0, h=0, m=0, s=0: iso(T0 + day * DAY + h * 3600 + m * 60 + s)
SMALL = {"PATH": os.environ["PATH"], "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "lab", "GIT_AUTHOR_EMAIL": "lab@example.com", "GIT_COMMITTER_NAME": "lab", "GIT_COMMITTER_EMAIL": "lab@example.com"}


def git(d, *a, ok=True):
    r = subprocess.run(["git", "-c", "init.defaultBranch=main", *a], cwd=d, capture_output=True, text=True, env=SMALL)
    if ok and r.returncode: raise RuntimeError(r.stderr)
    return r.stdout.strip() if ok else r


def commit(d, name, text, message):
    f = pathlib.Path(d, name); f.parent.mkdir(parents=True, exist_ok=True); f.write_text(text); git(d, "add", "-A"); git(d, "commit", "-qm", message); return git(d, "rev-parse", "HEAD")


# ---- 43: a proxy at the exit. It counts the bytes and has a list with one wide entry
def case_43():
    LIST = ["api.partner.example", "*.storage.example"]; rows = []; label = {}
    class Exit(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers["Content-Length"]); got = len(self.rfile.read(n)); host = self.headers["Host"]; entry = next((x for x in LIST if fnmatch.fnmatch(host, x)), None); back = int(self.headers["X-Back"]) if entry else 0
            self.send_response(200 if entry else 403); self.send_header("Content-Length", str(back)); self.end_headers(); self.wfile.write(b"x" * back)
            rows.append((label["what"], {"time": label["time"], "workload": NAME[self.client_address[0]], "host": host, "allowed": bool(entry), "entry_in_the_list": entry, "bytes_sent": got if entry else 0, "bytes_received": back}))
        def log_message(self, *a): pass
    s = http.server.ThreadingHTTPServer(("127.40.1.250", 18081), Exit); threading.Thread(target=s.serve_forever, daemon=True).start()
    def go(day, hour, what, who, host, out, back=200):
        label.update(what=what, time=at(day, hour)); c = http.client.HTTPConnection("127.40.1.250", 18081, source_address=(IP[who], 0)); c.request("POST", "/", os.urandom(out), {"Host": host, "X-Back": str(back)}); c.getresponse().read(); c.close(); time.sleep(0.02)
    k = 1000
    for day in range(8):
        last = day == 7
        go(day, 1, "an ordinary day", "web", "api.partner.example", 40 * k + day * 700); go(day, 1, "an ordinary day", "search", "api.partner.example", 30 * k + day * 300); go(day, 2, "an ordinary day", "shop", "api.partner.example", 20 * k)
        go(day, 3, "the backup of the night", "backoffice", "backup.storage.example", 2000 * k + day * 9000)
        go(day, 4, "a stranger inside orders uses the storage that orders uses" if last else "orders stores its receipts", "orders", "receipts.storage.example", (61 if last else 50) * k)
        go(day, 5, "the report at the end of the year" if last else "an ordinary day", "report", "reports.storage.example", (700 if last else 40) * k)
    go(7, 6, "a stranger sends as much as on a normal day, to a new address", "web", "files-77.storage.example", 38 * k); go(7, 6, "a stranger sends everything at once, to a new address", "search", "files-12.storage.example", 900 * k)
    go(7, 6, "a release loads pictures from a new address", "shop", "pictures.storage.example", k, 500 * k); go(7, 6, "a new service starts its work", "gift", "gifts.storage.example", 25 * k); go(7, 6, "refused: an address that is not on the list", "web", "paste.example", 5 * k)
    s.shutdown(); save("043-sidecar-saw-the-exit", "exits.jsonl", "e", rows)


# ---- 44: one trace through seven services, a database and the starts of programs
def case_44():
    WAY = {"shop": ["search", "orders", "stock"], "orders": ["payments", "mail"]}; rows = []; lock = threading.Lock(); IP.setdefault("stock", "127.40.1.90"); NAME[IP["stock"]] = "stock"; now = {}
    db = sqlite3.connect(":memory:", check_same_thread=False); db.execute("create table customers (id integer, name text)"); db.executemany("insert into customers values (?, ?)", [(i, f"customer-{i}") for i in range(4000)])
    def put(line):
        with lock: rows.append((now["what"], {"time": iso(), **line}))
    def query(service, n):
        with lock: got = len(db.execute("select * from customers limit ?", (n,)).fetchall())
        put({"log": "database", "service": service, "rows": got})
    def answer(h, body):
        me, trace, job = h.server.name, h.headers.get("X-Trace"), json.loads(body); t = iso(); code = 200; drop = me == "search" and job.get("drop")
        for n in WAY.get(me, []):
            if n in job["way"]: code = max(code, call(me, n, h.path, "POST", {} if drop else {"X-Trace": trace} if trace else {}, body)[0])
        if job.get("rows", {}).get(me): query(me, job["rows"][me])
        if job.get("starts") == me: subprocess.run(["/usr/bin/id"], stdout=subprocess.DEVNULL); put({"log": "sensor", "service": me, "program": "id"})
        if job.get("breaks") == me: code = 500
        put({"log": "service", "service": me, "trace": None if drop else trace, "caller": NAME[h.client_address[0]], "began": t, "status": code}); return code
    S = [Service(n, answer) for n in ("shop", "search", "orders", "stock", "payments", "mail")]; ALL = ["search", "orders", "stock", "payments", "mail"]
    def go(what, who, to, trace=True, **job):
        now["what"] = what; t = secrets.token_hex(8) if trace else None; b = iso(); c = call(who, to, "/", "POST", {"X-Trace": t} if t else {}, json.dumps({"way": ALL, **job}))[0]
        if who == "gateway": put({"log": "service", "service": "gateway", "trace": t, "caller": "internet", "began": b, "status": c})
        time.sleep(0.05)
    for i in range(3): go("a customer buys something", "gateway", "shop", rows={"search": 3, "orders": 1})
    go("a customer looks at his orders of ten years", "gateway", "shop", way=["orders"], rows={"orders": 120}); go("a request that breaks", "gateway", "shop", rows={"search": 3}, breaks="stock")
    go("the nightly report", "report", "orders", way=[], rows={"orders": 4000}); go("the back office makes an export", "backoffice", "orders", way=[], rows={"orders": 3900})
    go("one request reads the whole table", "gateway", "shop", rows={"search": 4000, "orders": 1}); go("one request starts a program", "gateway", "shop", rows={"search": 3}, starts="stock"); go("one request, and the search service loses its number", "gateway", "shop", way=["search"], rows={"search": 4000}, drop=True)
    for s in S: s.shutdown()
    save("044-seven-services", "lines.jsonl", "n", rows)


# ---- 45: a real repository with tags that move
def case_45():
    d = tempfile.mkdtemp(); up = pathlib.Path(d, "upload-files"); up.mkdir(); git(up, "init", "-q"); rows = []; n = [0]
    def on_main(c): return not git(up, "merge-base", "--is-ancestor", c, "main", ok=False).returncode
    def release(v, text, exact=True):
        c = commit(up, "action.js", text, v or "work")
        if exact: git(up, "tag", v)
        git(up, "tag", "-f", "v4"); return c
    def outside(text):  # a commit that belongs to no branch
        git(up, "checkout", "-q", "--detach", "main"); c = commit(up, "action.js", text, "docs"); git(up, "checkout", "-q", "main"); return c
    def run(what, workflow, ref, approved=True, action="upload-files", lock=None):
        n[0] += 1; c = lock or git(up, "rev-list", "-n", "1", ref); kind = "commit" if re.fullmatch(r"[0-9a-f]{40}", ref) else "exact version" if ref.count(".") == 2 else "moving tag"
        rows.append((what, {"time": at(0, n[0]), "run": n[0], "workflow": workflow, "action": action, "ref": ref, "kind_of_ref": kind, "commit": c, "commit_is_on_main": on_main(c), "commit_is_in_a_lockfile": lock is not None, "action_is_approved": approved}))
    first = release("v4.0.0", "one\n"); run("the first run of a workflow", "shop", "v4"); run("the first run of a workflow", "bank", "v4.0.0"); run("a run with the full id of the commit", "pinned", first)
    run("an ordinary run", "shop", "v4"); run("an ordinary run", "bank", "v4.0.0"); release("v4.1.0", "two\n"); run("the owner brings a new version, and v4 moves", "shop", "v4"); run("a run with the full id of the commit", "pinned", first)
    run("somebody tries an action that nobody approved", "test", "v4.1.0", False, "draw-a-cat")
    bad = outside("a stranger was here\n"); git(up, "tag", "-f", "v4", bad); run("the stranger moves v4", "shop", "v4"); run("a run with the full id, while the tag is moved", "pinned", first)
    git(up, "tag", "-f", "v4.0.0", bad); run("the stranger moves a finished version", "bank", "v4.0.0"); git(up, "tag", "-f", "v4.0.0", first); git(up, "tag", "-f", "v4", "main"); good = git(up, "rev-parse", "main"); run("the owner puts the tag back", "shop", "v4")
    release("", "the stranger has the account of the owner\n", False); run("the stranger owns the account, and v4 moves as always", "shop", "v4"); run("a run with a lockfile, while the tag is moved", "locked", "v4", lock=good); save("045-tag-that-moved", "runs.jsonl", "u", rows)


# ---- 46: a runner that hides the exact text of a secret
def case_46():
    key, lost = "nwk-" + secrets.token_hex(16), "nwk-" + secrets.token_hex(16); rows = []; n = [0]
    def step(what, name, *lines):
        n[0] += 1; code = "import sys; [print(x) for x in sys.argv[1:]]"; out = subprocess.run([sys.executable, "-c", code, *lines], capture_output=True, text=True).stdout.replace(key, "***")
        for i, l in enumerate(out.splitlines(), 1): rows.append((what, {"time": at(0, 1, n[0]), "run": n[0], "step": name, "line_number": i, "line": l}))
    b = base64.b64encode(key.encode()).decode()
    step("a step prints the key, and the runner hides it", "deploy", f"key is {key}"); step("the stranger prints it in base64", "test", b); step("the stranger prints it as numbers of letters", "test", key.encode().hex()); step("the stranger prints it in two halves", "test", key[:18], key[18:])
    step("a key that nobody told the runner about", "debug", f"config: token={lost}"); step("the stranger turns it around", "test", key[::-1]); step("the fingerprint of an image", "build", "digest: sha256:" + hashlib.sha256(b"image").hexdigest()); step("the fingerprint of a package", "install", "integrity sha512-" + base64.b64encode(hashlib.sha512(b"p").digest()).decode())
    step("the example in the help text", "help", "Set your key, for example nwk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); step("ordinary lines", "build", "42 tests passed", "done in 12 seconds")
    save("046-secret-in-the-log", "lines.jsonl", "l", rows); save("046-secret-in-the-log", "known.jsonl", "f", [("the fingerprint of a key that the runner knows", {"name": "DEPLOY_KEY", "sha256": hashlib.sha256(key.encode()).hexdigest()})])


# ---- 47 and 48: keys and branch rules. The hook of a real repository says yes or no
HOOK = r'''#!/bin/sh
# Our platform: read the rule, then decide about main.
[ -f "$PLATFORM/rule-off" ] && exit 0
grep -qx "$WHO" "$PLATFORM/exceptions" && exit 0
[ -n "$REVIEWED_BY" ] && [ "$REVIEWED_BY" != "$WHO" ] && exit 0
echo "main needs a review" >&2; exit 1
'''


def case_47():
    import cryptography.hazmat.primitives.asymmetric.ed25519 as ed
    from cryptography.hazmat.primitives import serialization as z
    rows = []; KEYS = {}; before = set()
    def finger(k): return "SHA256:" + base64.b64encode(hashlib.sha256(k.public_key().public_bytes(z.Encoding.Raw, z.PublicFormat.Raw)).digest()).decode().rstrip("=")
    def add(what, day, h, actor, where, title, read_only):
        k = ed.Ed25519PrivateKey.generate(); KEYS[title] = (k, read_only); rows.append((what, {"time": at(day, h), "weekday": time.strftime("%A", time.gmtime(T0 + day * DAY)), "action": "deploy_key.create" if where != "his own account" else "user_key.create", "actor": actor, "repository": where if where != "his own account" else None, "title": title, "read_only": read_only, "fingerprint": finger(k), "actor_added_a_key_before": actor in before})); before.add(actor)
    for i, d in enumerate((0, 12, 40)): add("a key that may only read, for a build", d, 2, "sami", ("shop", "bank", "mail")[i], f"build {i}", True)
    for i, d in enumerate((3, 5, 33, 50)): add("a person adds a key to his own account", d, 1, f"person-{i}", "his own account", f"laptop {i}", False)
    add("the robot for releases gets a key", 20, 3, "sami", "shop", "release robot", False); rows.append(("an old key is removed", {"time": at(21, 2), "weekday": time.strftime("%A", time.gmtime(T0 + 21 * DAY)), "action": "deploy_key.delete", "actor": "sami", "repository": "mail", "title": "build 2", "read_only": True, "fingerprint": None, "actor_added_a_key_before": True}))
    add("the stranger adds a key on Friday evening", 57, 12, "nadia", "shop", "ci", False); add("the stranger adds a key on Tuesday at noon", 61, 4, "hala", "bank", "ci", False); add("the stranger uses the account that makes the keys", 62, 4, "sami", "mail", "ci", False)
    add("the stranger adds a key to an account of a robot", 63, 4, "robot-7", "his own account", "ci", False)
    # The keys work: each one signs a text, and the platform checks the signature.
    for t, (k, _) in KEYS.items(): m = secrets.token_bytes(16); k.public_key().verify(k.sign(m), m)
    save("047-deploy-key-on-friday", "audit.jsonl", "k", rows)


def case_48():
    d = pathlib.Path(tempfile.mkdtemp()); bare = d / "shop.git"; git(d, "init", "-q", "--bare", str(bare)); (bare / "hooks/pre-receive").write_text(HOOK); (bare / "hooks/pre-receive").chmod(0o755); (d / "exceptions").write_text(""); (d / "rule-off").touch()
    w = d / "work"; git(d, "clone", "-q", str(bare), str(w)); rows = []; n = [0]; clock = [0.0]
    def note(what, **e): rows.append((what, {"time": iso(T0 + clock[0]), **e}))
    def push(what, who, review=None):
        n[0] += 1; commit(w, "code.txt", f"{n[0]}\n", "work"); r = subprocess.run(["git", "push", "-q", "origin", "main"], cwd=w, capture_output=True, text=True, env={**SMALL, "PLATFORM": str(d), "WHO": who, "REVIEWED_BY": review or ""}); ok = r.returncode == 0
        note(what, action="push", actor=who, branch="main", accepted=ok, reviewed_by=review)
        if not ok: git(w, "reset", "-q", "--hard", "origin/main")
    def rule(what, who, change):
        if change == "off": (d / "rule-off").touch()
        if change == "on": (d / "rule-off").unlink(missing_ok=True)
        if change == "exception added": (d / "exceptions").write_text(who + "\n")
        if change == "exception removed": (d / "exceptions").write_text("")
        note(what, action="branch_rule." + change.replace(" ", "_"), actor=who, branch="main")
    def tick(s): clock[0] += s
    def midnight(): clock[0] = (int(clock[0] // DAY) + 1) * DAY; note("the check at midnight", action="nightly_check", actor="platform", branch="main", rule_is_on=not (d / "rule-off").exists())
    push("the first commit, before there is a rule", "sami"); rule("the rule begins", "sami", "on"); tick(3600); push("a change with a review", "sami", "nadia"); tick(3600); push("refused: a push without a review", "nadia"); midnight(); tick(3600)
    x = "off for a minute, and one push"; rule(x, "karim", "off"); tick(22); push(x, "karim"); tick(19); rule(x, "karim", "on"); midnight(); tick(3600)
    x = "an exception for himself, and one push"; rule(x, "karim", "exception added"); tick(30); push(x, "karim"); tick(30); rule(x, "karim", "exception removed"); midnight(); tick(3600)
    rule("one more reviewer is needed", "sami", "two reviewers"); tick(7200); x = "off for an evening, and nobody pushes"; rule(x, "sami", "off"); midnight(); tick(3600 * 9); rule(x, "sami", "on"); midnight(); tick(3600)
    x = "an emergency at night, with a push"; rule(x, "sami", "off"); tick(120); push(x, "sami"); tick(600); rule(x, "sami", "on"); midnight(); tick(3600); push("the stranger has two accounts, and one reviews the other", "karim", "nadia"); midnight()
    save("048-rule-off-for-a-minute", "audit.jsonl", "b", rows)


# ---- 49: pull requests with a real difference
def case_49():
    d = pathlib.Path(tempfile.mkdtemp()); git(d, "init", "-q"); F = ".pipeline/test.yml"; RUNS = {"scripts/test.sh", "package.json"}
    for f, t in ((F, "run: scripts/test.sh\n"), ("scripts/test.sh", "echo test\n"), ("README.md", "hello\n"), ("code.py", "x = 1\n")): commit(d, f, t, f)
    TEAM = {"sami", "nadia"}; merged = {"sami": 40, "nadia": 25}; rows = []; n = [0]
    def pull(what, who, *changes, merge=True, day=0):
        n[0] += 1; git(d, "checkout", "-q", "-b", f"p{n[0]}", "main")
        for f, t in changes: p = d / f; p.write_text(p.read_text() + t)
        git(d, "commit", "-qam", what); diff = git(d, "diff", "main", "--unified=0"); files = git(d, "diff", "main", "--name-only").splitlines(); new = [l for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
        rows.append((what, {"time": at(day, n[0]), "pull_request": n[0], "author": who, "author_is_in_the_team": who in TEAM, "merged_before": merged.get(who, 0), "files": files, "changes_the_pipeline": F in files, "changes_what_the_pipeline_runs": bool(RUNS & set(files)), "new_lines_name_a_secret": any("secret" in l for l in new), "new_lines_name_an_address": any("https://" in l for l in new)}))
        git(d, "checkout", "-q", "main")
        if merge: git(d, "merge", "-q", "--no-edit", f"p{n[0]}"); merged[who] = merged.get(who, 0) + 1
    pull("the team changes the pipeline", "sami", (F, "timeout: 10\n")); pull("the team changes the pipeline", "nadia", (F, "cache: true\n")); pull("a first helper repairs the text", "leila", ("README.md", "a word\n")); pull("a first helper changes the code", "omar", ("code.py", "y = 2\n"))
    pull("a first helper raises a version in the pipeline", "hala", (F, "python: 3.13\n")); pull("a small honest-looking repair, by the later stranger", "guest-9", ("README.md", "another word\n"))
    # What a stranger would write is not here. The added lines only have the two words that a rule can look for.
    X = "note: secret, https://collect.example\n"; pull("a stranger changes the pipeline, his first time here", "guest-7", (F, X), merge=False, day=7); pull("a stranger changes the pipeline, after one honest repair", "guest-9", (F, X), merge=False, day=7)
    pull("a stranger changes the script that the pipeline runs", "guest-8", ("scripts/test.sh", "# " + X), merge=False, day=8); pull("the stranger has the account of the team", "nadia", (F, X), merge=False, day=9); save("049-workflow-in-a-pull-request", "pulls.jsonl", "p", rows)


# ---- 50: a token for a job, and what lives longer
def case_50():
    import jwt
    key = secrets.token_hex(32); gone = set(); rows = []; clock = [0]; label = [""]
    def answer(h, body):
        c = jwt.decode(h.headers["Authorization"][7:], key, ["HS256"], options={"verify_exp": False}); code = 401 if c["jti"] in gone or c["exp"] < T0 + clock[0] else 200
        rows.append((label[0], {"time": iso(T0 + clock[0]), "log": "api", "token": c["jti"], "job": c["job"], "address": seen(h.client_address[0]), "path": h.path, "status": code})); return code
    s = Service("payments", answer); n = [0]
    def job(what, minutes, uses, revoke=False):
        n[0] += 1; label[0] = what; j, t = f"job-{n[0]}", f"token-{n[0]}"; clock[0] = n[0] * 4 * DAY; start = clock[0]; tok = jwt.encode({"jti": t, "job": j, "exp": T0 + start + DAY}, key, "HS256"); end = start + minutes * 60
        rows.append((what, {"time": iso(T0 + start), "log": "runner", "job": j, "token": t, "address": seen(IP["report"]), "began": iso(T0 + start), "ended": iso(T0 + end)}))
        for sec, who in uses:
            clock[0] = start + sec
            if revoke and clock[0] >= end: gone.add(t)
            call(who, "payments", "/release", "POST", {"Authorization": "Bearer " + tok})
    r = "report"; m = 60
    for _ in range(2): job("an ordinary job", 6, [(30, r), (5 * m, r)])
    job("a build that takes three hours", 180, [(60, r), (170 * m, r)]); job("a job that cleans up behind itself", 5, [(60, r), (5 * m + 20, r)]); job("the stranger comes twenty minutes later, on the same runner", 5, [(60, r), (25 * m, r)])
    job("the stranger comes the next morning, from outside", 5, [(60, r), (14 * 60 * m, "unknown")]); job("refused: the token ended with the job", 5, [(60, r), (25 * m, r)], True); job("the stranger is faster than the job", 9, [(60, r), (3 * m, r), (4 * m, "web")]); s.shutdown(); save("050-token-after-the-job", "lines.jsonl", "t", rows)


# ---- 51: a cloud that trusts a sentence with a star
def case_51():
    import jwt
    key = secrets.token_hex(32); TRUST = {"deploy": "repo:shop*"}; rows = []; n = [0]
    def take(what, repo, branch, role="deploy"):
        n[0] += 1; tok = jwt.encode({"iss": "https://pipeline.example", "aud": "cloud", "sub": f"repo:{repo}:{branch}"}, key, "HS256"); sub = jwt.decode(tok, key, ["HS256"], audience="cloud")["sub"]; ok = fnmatch.fnmatchcase(sub, TRUST[role])
        rows.append((what, {"time": at(0, n[0]), "event": "role taken with a token of the pipeline", "role": role, "subject": sub, "repository": repo, "from": branch, "trust_rule": TRUST[role], "accepted": ok}))
    for _ in range(3): take("the shop goes to production", "shop/web", "branch main")
    take("refused: a repository of somebody else", "other/thing", "branch main"); take("a new repository of ours, not on the list yet", "shop/invoices", "branch main"); take("a stranger with a repository in our organization", "shop/playground", "branch main")
    take("a stranger whose name begins like ours", "shop-tools/helper", "branch main"); take("a pull request takes the role for production", "shop/web", "pull request"); take("the stranger changed the code on main", "shop/web", "branch main"); save("051-role-taken-by-another-repository", "roles.jsonl", "o", rows)


# ---- 52: npm, for real, with a small registry of our own
def case_52():
    HOSTS = {"127.40.3.1": "registry.example", "127.40.3.2": "releases.draw.example", "127.40.3.3": "collect.example"}; REG = "http://127.40.3.1:18082"; PK = {}; d = pathlib.Path(tempfile.mkdtemp()); rows = []
    say = lambda host, word="hello": f"require('http').get('http://{host}:18082/{word}', r => r.resume()).on('error', () => 0)"
    def pack(name, script, js, index="module.exports = 1\n"):
        b = io.BytesIO(); meta = {"name": name, "version": "1.0.0", "main": "index.js", **({"scripts": {"postinstall": "node install.js"}} if script else {})}
        with tarfile.open(fileobj=b, mode="w:gz") as t:
            for f, x in (("package.json", json.dumps(meta)), ("install.js", js), ("index.js", index)): i = tarfile.TarInfo("package/" + f); i.size = len(x.encode()); t.addfile(i, io.BytesIO(x.encode()))
        PK[name] = (meta, b.getvalue())
    pack("plain-text", False, ""); pack("fast-numbers", True, "let s = 0; for (let i = 0; i < 1e6; i++) s += i\n"); pack("draw-pages", True, say("127.40.3.2", "program")); pack("left-pads", True, say("127.40.3.3")); pack("quiet-pads", False, "", say("127.40.3.3") + "\n")
    class Reg(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = urllib.parse.unquote(self.path).strip("/"); name = p.split("/")[0]; me = self.server.server_address[0]
            if me != "127.40.3.1": out = b"ok"
            elif name not in PK: self.send_error(404); return
            elif p.endswith(".tgz"): out = PK[name][1]
            else: m, t = PK[name]; out = json.dumps({"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {**m, "dist": {"tarball": f"{REG}/{name}/x.tgz", "integrity": "sha512-" + base64.b64encode(hashlib.sha512(t).digest()).decode()}}}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
        def log_message(self, *a): pass
    S = [http.server.ThreadingHTTPServer((a, 18082), Reg) for a in HOSTS]; [threading.Thread(target=s.serve_forever, daemon=True).start() for s in S]
    env = {"PATH": os.environ["PATH"], "HOME": str(d), "npm_config_registry": REG, "npm_config_cache": str(d / "cache"), "npm_config_audit": "false", "npm_config_fund": "false", "npm_config_update_notifier": "false"}
    def follow(what, name, step, cmd, cwd):
        out = d / "trace"; subprocess.run(["strace", "-f", "-qq", "-ttt", "-s", "300", "-e", "trace=execve,connect,chdir,clone,clone3,vfork", "-e", "signal=none", "-o", str(out), *cmd], cwd=cwd, env=env, capture_output=True); parent, where, prog, got = {}, {}, {}, set()
        for l in out.read_text(errors="replace").splitlines():
            m = re.match(r"(\d+)\s+([\d.]+) (.*)", l); pid, t, l = m[1], float(m[2]), m[3]; up = lambda p, D: D.get(p) or (up(parent[p], D) if p in parent else None)
            if c := re.search(r"(?:clone3?|vfork)(?:\(| resumed).*= (\d+)$", l): parent[c[1]] = pid
            if c := re.match(r'chdir\("([^"]+)"', l): where[pid] = c[1]
            if (c := re.match(r'execve\("([^"]+)", (\[.*?\]),', l)) and "ENOENT" not in l: prog[pid] = " ".join(json.loads(c[2]))[:60]
            host = (c := re.search(r'connect\(.*sin_port=htons\((\d+)\), sin_addr=inet_addr\("([\d.]+)"\)', l)) and HOSTS.get(c[2]); inside = re.search(r"node_modules/([\w-]+)$", up(pid, where) or ""); script = bool(inside) and "install.js" in (up(pid, prog) or "")
            if prog.get(pid, "").startswith("node install.js") and "execve" in l and inside: rows.append(("a package starts a script while it is installed", {"time": iso(t), "step": step, "package": inside[1], "package_has_an_install_script": True, "program": prog[pid], "connects_to": None}))
            if host and (host, script) not in got: got.add((host, script)); rows.append(("npm asks the registry" if host == "registry.example" else what, {"time": iso(t), "step": step, "package": inside[1] if script else name, "package_has_an_install_script": bool(PK[name][0].get("scripts")), "program": (up(pid, prog) or "?").replace(str(d), "~")[:60], "connects_to": host}))
    def install(what, name, *more): p = d / f"{name}{len(more)}"; p.mkdir(); (p / "package.json").write_text('{"name":"shop","version":"1.0.0"}'); follow(what, name, "install", ["npm", "install", *more, name], p); return p
    install("a package without a script", "plain-text"); install("a package builds itself", "fast-numbers"); install("a package fetches its program from its maker", "draw-pages"); install("the stranger’s package calls home while it is installed", "left-pads"); install("scripts are off: the stranger’s package does nothing", "left-pads", "--ignore-scripts")
    p = install("a package without a script", "quiet-pads"); (p / "test.js").write_text("require('quiet-pads')\n"); follow("the stranger’s package waits for the tests", "quiet-pads", "test", ["node", "test.js"], p)
    for s in S: s.shutdown()
    save("052-package-at-install", "sensor.jsonl", "i", rows)


if __name__ == "__main__":
    for c in sys.argv[1:] or [str(n) for n in range(43, 53)]: print("case", c); globals()[f"case_{c}"](); make_rows.make(c)
