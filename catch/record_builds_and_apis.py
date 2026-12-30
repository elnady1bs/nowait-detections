#!/usr/bin/env python3
"""Records the evidence for cases 53, 55 to 59 and 61 to 64: machines that build, and services that answer strangers. Nothing leaves the computer.

  python3 catch/record_builds_and_apis.py [53 55 ... 64]

Needs git (55, 56) and pip install pyjwt cryptography (59).
The processes, clones, commits, archives, answers and password checks are real. The code platform, the registry and the runner are small programs of our own, so the names of the fields are ours. The clock of the story is ours, except in 53. The names are invented."""
from datetime import datetime
import base64, contextlib, hashlib, http.client, http.server, io, json, os, pathlib, re, secrets, shutil, signal, subprocess, sys, tarfile, tempfile, threading, time, traceback
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
from record_delivery import SMALL, T0, at, commit, git
import make_rows
from record_services import iso, save
DAY = 86400


# ---- 53: real processes on a runner that nobody replaces
def case_53():
    d = pathlib.Path(tempfile.mkdtemp()); rows = []; KEEP = []; me = os.getpid()
    for n in ("runner", "build-cache", "compiler", "tests", "node-helper"): shutil.copy("/usr/bin/sleep", d / n)
    (d / "tmp").mkdir(); shutil.copy("/usr/bin/sleep", d / "tmp/build-cache")
    boot = time.clock_gettime(time.CLOCK_BOOTTIME) - time.time(); tick = os.sysconf("SC_CLK_TCK")
    def start(path, job, clean=False): p = subprocess.Popen([str(d / path), "300"], env={} if clean else {"JOB": job}, start_new_session=True); KEEP.append(p); return p
    def look(job, began, names):
        for p in KEEP:
            if p.poll() is not None: continue
            s = pathlib.Path(f"/proc/{p.pid}"); t = float((s / "stat").read_text().rsplit(")", 1)[1].split()[19]) / tick - boot; env = dict(x.split("=", 1) for x in (s / "environ").read_text().split("\0") if "=" in x)
            path = os.readlink(s / "exe").replace(str(d), "/runner"); rows.append((names[(path, env.get("JOB"))], {"time": iso(), "job": job, "job_began": iso(began), "program": path.rsplit("/", 1)[-1], "path": path, "process_began": iso(t), "started_by_job": env.get("JOB"), "older_than_this_job": t < began - 0.05}))
    def job(n, *mine, guests=()):
        time.sleep(0.4); began = time.time(); mine = [start(m, n) for m in mine]
        for g, clean in guests: start(g, n, clean)
        time.sleep(0.2); return n, began, mine
    def end(mine): [(p.kill(), p.wait()) for p in mine]
    R = {("/runner/runner", None): "the runner itself", ("/runner/build-cache", None): "the cache for builds"}
    own = lambda j: {("/runner/compiler", j): "a program of this job", ("/runner/tests", j): "a program of this job"}
    start("runner", "", True); start("build-cache", "", True)
    n, b, m = job("job-1", "compiler"); look(n, b, {**R, **own("job-1")}); end(m)
    n, b, m = job("job-2", "tests", guests=(("node-helper", False), ("tmp/build-cache", True))); G = {("/runner/node-helper", "job-2"): "the stranger starts a program and leaves it there", ("/runner/tmp/build-cache", None): "the stranger starts a program with the name of the cache"}; look(n, b, {**R, **own("job-2"), **G}); end(m)
    G = {("/runner/node-helper", "job-2"): "a guest from an earlier job", ("/runner/tmp/build-cache", None): "a guest with the name of the cache"}
    n, b, m = job("job-3", "compiler", "tests"); look(n, b, {**R, **own("job-3"), **G}); end(m)
    for p in KEEP: p.kill(); p.wait()
    KEEP.clear(); start("runner", "", True); n, b, m = job("job-4", "compiler"); look(n, b, {("/runner/runner", None): "a new machine for each job: only the runner", ("/runner/compiler", "job-4"): "a program of this job"}); end(m)
    n, b, m = job("job-5"); f = d / "profile"; f.write_text(f"exec {d}/tests 300\n"); p = subprocess.Popen(["/bin/sh", str(f)], env={"JOB": "job-5"}, start_new_session=True); KEEP.append(p); time.sleep(0.2); look(n, b, {("/runner/runner", None): "the runner itself", ("/runner/tests", "job-5"): "a line in the settings of the shell starts the guest again"})
    for p in KEEP: p.kill(); p.wait()
    save("053-runner-kept-a-guest", "processes.jsonl", "p", rows)


# ---- 55: real clones, one line for each
def case_55():
    d = pathlib.Path(tempfile.mkdtemp()); R = [f"repo-{i:02d}" for i in range(1, 31)]; rows = []; n = [0]; m = {}
    for r in R: (d / r).mkdir(); git(d / r, "init", "-q"); commit(d / r, "code.txt", r, "first")
    def clone(what, day, hour, who, repo):
        n[0] += 1; t = d / f"c{n[0]}"; git(d, "clone", "-q", str(d / repo), str(t)); assert (t / "code.txt").read_text() == repo; shutil.rmtree(t); m[(day, hour)] = m.get((day, hour), 0) + 1; rows.append((what, {"time": at(day, hour, m[(day, hour)]), "action": "git.clone", "person": who, "repository": repo, "days_in_the_company": {"new-lina": day - 9, "new-omar": day - 10}.get(who, 400 + day)}))
    for day in range(11):
        for i, who in enumerate(("nadia", "sami", "karim", "hala")):
            for k in range(1 + (day + i) % 3): clone("an ordinary day", day, 1 + i, who, R[(i * 4 + k) % 30])
        if day != 10:
            for r in R: clone("the backup of all repositories", day, 0, "backup", r)
    for r in R: clone("the backup of all repositories", 10, 0, "backup", r)
    for k in range(8): clone("a new colleague gets his computer", 10, 2, "new-omar", R[k])
    for _ in range(40): clone("a script asks for one repository again and again", 10, 3, "sami-script", R[4])
    for r in R[:28]: clone("the stranger with an old account takes everything", 10, 5, "karim", r)
    for r in R[:26]: clone("the stranger with a new account takes everything", 10, 6, "new-lina", r)
    for day in range(6, 11):
        for k in range(3): clone("the stranger takes three each day", day, 7, "robin", R[(day - 6) * 3 + k])
    save("055-clone-of-everything", "clones.jsonl", "c", rows)


# ---- 56: a repository that a cluster follows
def case_56():
    d = pathlib.Path(tempfile.mkdtemp()) / "cluster"; d.mkdir(); git(d, "init", "-q"); rows = []; n = [0]
    for f, t in (("shop/web.yml", "kind: Deployment\nimage: shop/web:1.0\nreplicas: 2\n"), ("shop/bank.yml", "kind: Deployment\nimage: shop/bank:1.0\n"), ("rights/roles.yml", "kind: Role\nmay: read\n")): commit(d, f, t, "first")
    def change(what, who, file, old, new, review=None, ticket=None, ok=True, when=None):
        n[0] += 1; day, hour = when or (0, n[0]); before = git(d, "rev-parse", "HEAD"); p = d / file; c = commit(d, file, p.read_text().replace(old, new), what); diff = [l for l in git(d, "diff", before, c, "--unified=0").splitlines() if re.match(r"[+-][^+-]", l)]
        if review: rows.append((what, {"time": at(day, hour), "log": "review", "commit": c, "reviewed_by": review, "ticket": ticket}))
        rows.append((what, {"time": at(day, hour, 3), "log": "sync", "commit": c, "author": who, "files": git(d, "diff", before, c, "--name-only").splitlines(), "changed_lines": [l[1:].strip() for l in diff], "applied": ok}))
    change("a change with a review", "nadia", "shop/web.yml", "replicas: 2", "replicas: 3", "sami", "T-11"); change("a change with a review", "sami", "rights/roles.yml", "may: read", "may: read, list", "nadia", "T-12")
    change("the robot raises a version", "version-robot", "shop/web.yml", "web:1.0", "web:1.1"); change("the robot raises a version", "version-robot", "shop/bank.yml", "bank:1.0", "bank:1.1")
    change("a change that does not work", "sami", "shop/bank.yml", "kind: Deployment", "kind: Deploiment", "nadia", "T-13", ok=False); change("a repair at night, without a review", "sami", "shop/bank.yml", "kind: Deploiment", "kind: Deployment", when=(0, 19))
    change("the stranger gives himself rights", "karim", "rights/roles.yml", "may: read, list", "may: everything", when=(1, 2)); change("the stranger uses the key of the robot", "version-robot", "rights/roles.yml", "may: everything", "may: everything, everywhere", when=(1, 3)); change("the stranger uses the key of the robot, and changes a version only", "version-robot", "shop/web.yml", "web:1.1", "web:1.1-fast", when=(1, 4)); change("the stranger uses the key of the robot, and takes the image from another place", "version-robot", "shop/web.yml", "image: shop/web:1.1-fast", "image: images.example/web:1.2", when=(1, 5))
    save("056-commit-with-no-ticket", "lines.jsonl", "g", rows)


# ---- 57: builds that take their time, first the work of the processor, the best of five. Then the clock on the wall while the computer has other work, as a platform would measure it. The numbers are different each time
def case_57(busy=False):
    load = [subprocess.Popen([sys.executable, "-S", "-c", "while True: pass"]) for _ in range(2 * (os.cpu_count() or 2))] if busy else []; rows = []; n = [0]; code = "import hashlib,sys,time\nx=b'x'\nfor _ in range(int(sys.argv[1])): x=hashlib.sha256(x).digest()\nprint(time.%s())" % ("perf_counter" if busy else "process_time")
    if busy: code = code.replace("x=b", "t=time.perf_counter()\nx=b").replace("print(time.perf_counter())", "print(time.perf_counter()-t)")
    def build(what, parts, hosts=("registry.example",)):
        n[0] += 1; t = sum(min(float(subprocess.run([sys.executable, "-S", "-c", code, str(int(v * 1300))], capture_output=True, text=True).stdout) for _ in range(1 if busy else 5)) for v in parts.values()); rows.append((what, {"time": at(n[0] // 4, n[0] % 4 * 2), "build": n[0], "seconds": round(t * 1000), "steps": list(parts), "called": list(hosts)}))
    P = {"install": 100, "compile": 200, "test": 300}
    # Every change is another size, so an ordinary build is never exactly as long as the last one.
    SIZE = [0, 24, -18, 9, -12, 30, 6, -24, 18, -6, 27, 3, -15, 21, -9, 12]; usual = lambda: build("an ordinary build", {**P, "compile": 200 + SIZE.pop()})
    for _ in range(12): usual()
    build("the cache was empty", {**P, "install": 750}); usual(); build("twenty more tests", {**P, "test": 372}); usual()
    build("the stranger adds a step of ten percent", {**P, "test": 366}, ("registry.example", "collect.example")); usual(); build("a new compiler, and it is slower", {**P, "compile": 290}); build("the stranger adds a step of three percent", {**P, "test": 318}, ("registry.example", "collect.example")); usual()
    for p in load: p.kill(); p.wait()
    save("057-twenty-seconds-longer", "busy.jsonl" if busy else "builds.jsonl", "z" if busy else "b", rows)
    if not busy: case_57(True)


# ---- 58: from a registry to production, by the fingerprint of a real archive
def case_58():
    rows = []; before = set(); n = [0]
    def line(what, day, h, **e): rows.append((what, {"time": at(day, h), **e}))
    def release(what, day, version, address, provenance, tag, wait=0):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t: x = f"{what} {version}".encode(); i = tarfile.TarInfo("index.js"); i.size = len(x); t.addfile(i, io.BytesIO(x))
        dig = "sha256:" + hashlib.sha256(b.getvalue()).hexdigest(); n[0] += 1
        line(what, day, 1, log="registry", package="date-words", version=version, digest=dig, published_from=address, address_is_known=address in before, has_provenance=provenance); before.add(address)
        if tag: line(what, day, 0, log="source", package="date-words", tag=version, commit=hashlib.sha1(version.encode()).hexdigest())
        # A build takes the newest version that is old enough for its setting. This one was published two hours ago.
        born, now = at(day, 1), at(day, 3); age = (datetime.fromisoformat(now[:19]) - datetime.fromisoformat(born[:19])).total_seconds() / 3600
        if age >= wait * 24:
            img = "sha256:" + hashlib.sha256(b"shop" + b.getvalue()).hexdigest(); line(what, day, 3, log="build", build=f"build-{n[0]}", took=[dig], image=img); line(what, day, 5, log="deploy", workload="shop/web", image=img)
        else: line(what, day, 3, log="build", build=f"build-{n[0]}", took=[], held_back=[dig], waits_days=wait, image=None)
    release("the first release", 0, "1.0.0", "203.0.113.10", True, True); release("an ordinary release", 9, "1.1.0", "203.0.113.10", True, True); release("a release from a hotel", 20, "1.2.0", "198.51.100.40", True, True)
    release("a release by hand, as in the old days", 30, "1.3.0", "203.0.113.10", False, True); release("the stranger publishes with the account of the maintainer", 41, "1.3.1", "198.51.100.77", False, False)
    release("the stranger publishes from the computer of the maintainer", 43, "1.3.2", "203.0.113.10", False, False); release("the same release, and our build waits three days", 44, "1.3.3", "198.51.100.77", False, False, wait=3); release("the stranger owns the source, too", 50, "1.4.0", "203.0.113.10", True, True)
    save("058-maintainer-to-production", "lines.jsonl", "m", rows)


# ---- small services that answer, for 59 and 61 to 63
class Small:
    def __init__(self, answer):
        me = self
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                b = self.rfile.read(int(self.headers.get("Content-Length") or 0)); code, out = answer(self, b); out = out.encode(); self.send_response(code); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
            do_POST = do_PATCH = do_GET
            def log_message(self, *a): pass
        self.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=self.s.serve_forever, daemon=True).start()
    def ask(self, verb, path, head=None, body=None): c = http.client.HTTPConnection(*self.s.server_address, timeout=5); c.request(verb, path, body, head or {}); r = c.getresponse(); t = r.read().decode(); c.close(); return r.status, t


def case_59():
    import jwt
    key = secrets.token_hex(32); OWNER = {101: "mira", 102: "mira", 103: "omar", 104: "lina", 105: "omar", 106: "sara"}; SHARED = {(104, "omar")}; rows = []; n = [0]; asked = set()
    def answer(h, b):
        who = jwt.decode(h.headers["Authorization"][7:], key, ["HS256"]); i = int(h.path.rsplit("/", 1)[1]); ok = i in OWNER and not (h.path.startswith("/strict") and OWNER[i] != who["sub"]); return (200, json.dumps({"order": i, "address": "..."})) if ok else (403 if i in OWNER else 404, "")
    s = Small(answer)
    def read(what, who, i, role="customer", root="/orders"):
        n[0] += 1; code, _ = s.ask("GET", f"{root}/{i}", {"Authorization": "Bearer " + jwt.encode({"sub": who, "role": role}, key, "HS256")}); rows.append((what, {"time": at(0, 1, n[0]), "user": who, "role": role, "route": root + "/{id}", "order": i, "owner": OWNER.get(i), "owner_is_the_user": OWNER.get(i) == who, "shared_with_the_user": (i, who) in SHARED, "first_time_for_this_user": (who, i) not in asked, "status": code})); asked.add((who, i))
    for who, i in (("mira", 101), ("mira", 102), ("omar", 103), ("omar", 105)): read("a customer reads his own order", who, i)
    read("a customer reads his own order again", "mira", 101)
    read("a customer mistypes a number", "mira", 999); read("the family shares an order", "omar", 104); read("the support helps a customer", "support-1", 103, "support"); read("a customer reads the order of a neighbor", "mira", 103); read("a customer reads the order of a neighbor", "mira", 104); read("a customer reads the same one again", "mira", 103)
    read("refused: this route asks for the owner", "mira", 103, root="/strict"); read("the stranger has an account of the support", "support-2", 106, "support"); save("059-read-their-neighbors", "reads.jsonl", "o", rows)


def case_61():
    rows = []; n = [0]
    def answer(h, b):
        debug = h.headers.get("X-Debug") != "off"
        if h.path == "/help": return 200, "What to do when you see the word Traceback: send us the number of the error."
        if h.path == "/user/none": return 404, "There is no user with the name mona@example.com"
        try: float(h.path.partition("amount=")[2] or "ten")
        except ValueError: t = traceback.format_exc().replace(str(HERE), "/srv/shop")
        if h.path == "/plain": return 500, "Something went wrong."
        if not debug: return 500, "Something went wrong. Number 4711."
        return (200 if h.path == "/table" else 500), "<pre>" + t + "</pre>"
    s = Small(answer)
    def go(what, path, outside=True, debug="on"):
        n[0] += 1; code, t = s.ask("GET", path, {"X-Debug": debug}); rows.append((what, {"time": at(0, 2, n[0]), "path": path, "caller": "203.0.113.50" if outside else "10.0.4.12", "caller_is_outside": outside, "status": code, "bytes": len(t), "has_the_word": "Traceback" in t, "has_a_file_and_a_line": bool(re.search(r'File "/[^"]+", line \d+', t)), "first_words": t[:60].replace("\n", " ")}))
    go("an error without details", "/plain"); go("an error without details", "/plain"); go("the help page explains the word", "/help"); go("a developer looks at an error, from inside", "/price?amount=ten", False)
    go("a stranger gets the inside of the program", "/price?amount=ten"); go("a stranger gets it, and the code says 200", "/table"); go("the same error, and debug is off", "/price?amount=ten", debug="off"); go("the answer tells who is a customer", "/user/none"); save("061-error-told-too-much", "answers.jsonl", "w", rows)


def case_62():
    rows = []; n = [0]; LIST = {"/v2/orders": None, "/v2/users": None, "/health": None, "/v1/orders": "partner-north"}
    def answer(h, b): p = h.path.split("?")[0]; return (200, "{}") if p in ("/v2/orders", "/v2/users", "/health", "/v1/orders", "/v1/users", "/beta/export", "/docs") else (404, "")
    s = Small(answer)
    def go(what, who, path, second=True):
        n[0] += 1; code, _ = s.ask("GET", path); note = LIST.get(path, "missing"); rows.append((what, {"time": at(0, 3, n[0]), "caller": who, "route": path, "status": code, "route_is_on_the_list": path in LIST, "only_for": note if note not in (None, "missing") else None, "caller_may_use_it": path in LIST and note in (None, who), "asked_for_a_second_factor": path.startswith("/v2")}))
    for _ in range(3): go("the app of today", "app", "/v2/orders")
    go("the app of today", "app", "/v2/users"); go("a health check", "load-balancer", "/health"); go("a partner who moves in March", "partner-north", "/v1/orders"); go("a partner who moves in March", "partner-north", "/v1/orders"); go("refused: a very old address", "guest-1", "/v0/users")
    go("a stranger uses the old version", "guest-2", "/v1/users"); go("a stranger finds the test from last summer", "guest-2", "/beta/export"); go("a stranger uses the door of the partner", "guest-3", "/v1/orders"); go("a page that nobody put on the list", "visitor", "/docs"); go("a stranger in the new version, with a stolen login", "app", "/v2/users"); save("062-old-version-has-visitors", "routes.jsonl", "v", rows)


def case_63():
    rows = []; n = [0]; CONTRACT = {"name", "phone", "language"}; known = set(CONTRACT); store = {}
    def answer(h, b):
        x = json.loads(b); u = h.headers["X-User"]
        if h.path == "/strict/me" and set(x) - CONTRACT: return 400, "unknown field"
        store.setdefault(u, {"role": "customer", "credit": 0}).update({k: v for k, v in x.items() if k in ("role", "credit", "name", "phone", "language", "theme")}); return 200, json.dumps(store[u])
    s = Small(answer)
    def send(what, who, path="/me", app="7.1", **body):
        n[0] += 1; code, _ = s.ask("PATCH", path, {"X-User": who}, json.dumps(body)); out = sorted(set(body) - CONTRACT); rows.append((what, {"time": at(0, 4, n[0]), "user": who, "app": app, "path": path, "fields": sorted(body), "values": [str(v) for v in body.values()], "fields_outside_the_contract": out, "how_many_outside": len(out), "a_field_we_never_saw": bool(set(body) - known), "status": code})); known.update(body)
    send("a customer changes his phone", "mira", phone="555-0101"); send("a customer changes his name", "omar", name="Omar Admin"); send("a customer changes his language", "lina", language="ar"); send("a new app sends a new field", "sara", app="7.2", theme="dark"); send("a new app sends a new field, again", "mira", app="7.2", theme="light")
    send("a stranger makes himself an administrator", "guest-4", role="admin"); send("a stranger gives himself money", "guest-5", credit=500); send("the next stranger does the same", "guest-6", role="admin"); send("refused: this route is strict", "guest-7", "/strict/me", role="admin"); send("a stranger writes into a field that is allowed", "guest-8", language="ar; and a second language")
    assert store["guest-4"]["role"] == "admin" and store["guest-5"]["credit"] == 500; save("063-field-nobody-sends", "bodies.jsonl", "d", rows)


# ---- 64: real password checks
def case_64():
    H = lambda p, s: hashlib.pbkdf2_hmac("sha256", p.encode(), s, 2000); salt = os.urandom(16); PW = {f"user-{i:02d}": secrets.token_hex(6) for i in range(1, 31)}; PW["user-19"] = "Winter2026!"; DB = {u: H(p, salt) for u, p in PW.items()}; rows = []; n = [0]; before = set(); failed = {}
    # After ten failures in one hour an address is blocked, and nobody checks its password any more. An address is known when this account got in from there earlier. So the first day gives every account its usual place.
    def login(what, who, pw, address, hour, day=1):
        n[0] += 1; shut = failed.get((address, day, hour), 0) >= 10; ok = not shut and H(pw, salt) == DB[who]; rows.append((what, {"time": at(day, hour, 0, n[0]), "account": who, "address": address, "address_is_known": (who, address) in before, "result": "success" if ok else "blocked" if shut else "failure"}))
        if not ok: failed[(address, day, hour)] = failed.get((address, day, hour), 0) + 1
        if ok: before.add((who, address))
    for i in range(1, 31): login("an ordinary login", f"user-{i:02d}", PW[f"user-{i:02d}"], f"203.0.113.{i}", 0, 0)
    login("an ordinary login", "user-08", PW["user-08"], "203.0.113.9", 0, 0)
    for i in (1, 2, 3): login("an ordinary login", f"user-{i:02d}", PW[f"user-{i:02d}"], f"203.0.113.{i}", 0)
    for _ in range(3): login("somebody forgot his password", "user-04", "wrong", "203.0.113.4", 1)
    login("somebody forgot his password", "user-04", PW["user-04"], "203.0.113.4", 1)
    for _ in range(40): login("an old phone tries the old password", "user-05", "old", "203.0.113.5", 2)
    for i in range(24): login("many addresses, and then a token", "user-06", f"guess-{i}", f"198.51.100.{i + 10}", 3)
    login("many addresses, and then a token", "user-06", PW["user-06"], "198.51.100.40", 3)
    for i in range(24): login("many addresses, and no token", "user-07", f"guess-{i}", f"198.51.100.{i + 60}", 4)
    for i in range(11, 31): login("one password for twenty accounts" if i != 19 else "one password for twenty accounts, and here it fits", f"user-{i}", "Winter2026!", f"192.0.2.{i}", 5)
    for a in ("203.0.113.8", "203.0.113.9", "198.51.100.200"): login("somebody travels and mistypes", "user-08", "wrong", a, 6)
    login("somebody travels and mistypes", "user-08", PW["user-08"], "198.51.100.200", 6)
    def owner(): login("many addresses, no token for them, and the owner works", "user-09", PW["user-09"], "203.0.113.9", 7)
    for i in range(24):
        if i == 1: owner()
        login("many addresses, no token for them, and the owner works", "user-09", f"guess-{i}", f"198.51.100.{i + 110}", 7)
    owner()
    for i in range(24): login("many addresses, a token, and they go on", "user-10", f"guess-{i}" if i != 11 else PW["user-10"], f"198.51.100.{i + 140}", 8)
    save("064-failures-then-one-token", "logins.jsonl", "f", rows)


if __name__ == "__main__":
    for c in sys.argv[1:] or ["53", "55", "56", "57", "58", "59", "61", "62", "63", "64"]: print("case", c); globals()[f"case_{c}"](); make_rows.make(c)
