#!/usr/bin/env python3
"""Records the evidence for cases 35 to 42 with small services of our own on one Linux computer. Nothing leaves the computer.

  python3 catch/record_services.py [35 36 ... 42]

Needs openssl, strace (35), redis-server (41) and pip install pyjwt cryptography (38).
Each service has its own loopback address, and we write a fitting pod address in its place. The log is written by the service that is called, as a proxy next to it would do it. In your mesh the fields have other names.
The connections, certificates, tokens, messages and times are real. The names of services and people are invented."""
import contextlib, hashlib, http.client, http.server, json, os, pathlib, re, secrets, signal, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.parse
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import make_rows
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE)); PORT = 18080
iso = lambda t=None: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t or time.time())) + f".{int((t or time.time()) % 1 * 1000):03d}Z"
NAMES = ["gateway", "shop", "orders", "payments", "accounts", "ledger", "backoffice", "recommendations", "newsletter", "monitor", "invoice-old", "web", "gift", "mail", "report", "catalog", "export", "search"]
IP = {n: f"127.40.1.{i}" for i, n in enumerate(NAMES, 10)}; IP["node"] = "127.20.0.11"; IP["unknown"] = "127.40.9.99"
for i in range(40): IP[f"service-{i + 1:02d}"] = f"127.40.2.{i + 10}"
NAME = {a: n for n, a in IP.items()}; seen = lambda a: a.replace("127.40.", "10.244.").replace("127.20.", "10.0.")


def save(folder, name, letter, rows, show=6):
    d = HERE / folder / "events"; d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("".join(json.dumps({"id": f"{letter}{i}", "what": w, "event": e}, separators=(",", ":"), ensure_ascii=False) + "\n" for i, (w, e) in enumerate(rows, 1))); n = {}
    for w, e in rows:
        n[w] = n.get(w, 0) + 1
        if n[w] == 1: print("  ", folder[:3], name, w, json.dumps(e)[:260])
    print("  ", folder[:3], name, n)


class Service(http.server.ThreadingHTTPServer):
    daemon_threads = True; request_queue_size = 256
    def __init__(self, name, answer, context=None, plain=True): self.name, self.answer, self.context, self.plain, self.refusals = name, answer, context, plain, []; super().__init__((IP[name], PORT), Handler); threading.Thread(target=self.serve_forever, daemon=True).start()
    def handle_error(self, *a): pass
    def get_request(self): s, a = super().get_request(); s.settimeout(20); return s, a


class Handler(http.server.BaseHTTPRequestHandler):
    """A TLS connection begins with the byte 22. So one port can take both, as a mesh does in its permissive mode."""
    def setup(self):
        s = self.server; self.peer, self.tls = None, "none"; first = self.request.recv(1, socket.MSG_PEEK)
        if first == b"\x16" and s.context:
            try: self.request = s.context.wrap_socket(self.request, server_side=True)
            except ssl.SSLError as e: s.refusals.append((self.client_address[0], e.reason)); raise
            self.tls = self.request.version(); self.peer = next((v for k, v in self.request.getpeercert().get("subjectAltName", ()) if k == "URI"), None)
        elif not s.plain: s.refusals.append((self.client_address[0], "PLAIN_TEXT")); raise ConnectionError
        super().setup()
    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n); r = self.server.answer(self, body); code, out = r if isinstance(r, tuple) else (r, b"FAKE\n")
        with contextlib.suppress(OSError): self.send_response(code); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    do_POST = do_GET
    def log_message(self, *a): pass


def call(who, to, path="/", verb="GET", head=None, body=None, context=None, timeout=5):
    k = dict(timeout=timeout, source_address=(IP[who], 0)); c = http.client.HTTPSConnection(IP[to], PORT, context=context, **k) if context else http.client.HTTPConnection(IP[to], PORT, **k)
    try: c.request(verb, path, body, head or {}); r = c.getresponse(); return r.status, r.read()
    finally: c.close()


# ---- 35: the starts of programs under a service
SHOP = r'''
import http.server, os, subprocess, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        # The hole, played. What a guest would write is not in this file. Each route starts one harmless command.
        if self.path == "/picture": subprocess.run(["/bin/sh", "-c", "id"], stdout=subprocess.DEVNULL)
        if self.path == "/picture/small": subprocess.run(["/usr/bin/id"], stdout=subprocess.DEVNULL)
        if self.path == "/invoice.pdf": subprocess.run(["/bin/sh", "-c", "true # make-pdf"], stdout=subprocess.DEVNULL)
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_POST
    def log_message(self, *a): pass
s = http.server.HTTPServer((sys.argv[1], 18080), H); os.write(1, b"ready\n"); s.serve_forever()
'''


def listens(pid):
    """Does this process wait for visitors? The kernel knows it."""
    ino = set()
    for f in os.listdir(f"/proc/{pid}/fd"):
        with contextlib.suppress(OSError): ino |= set(re.findall(r"socket:\[(\d+)\]", os.readlink(f"/proc/{pid}/fd/{f}")))
    return any(l.split()[3] == "0A" and l.split()[9] in ino for l in open(f"/proc/{pid}/net/tcp").readlines()[1:])


def case_35():
    d = pathlib.Path(tempfile.mkdtemp()); (d / "shop.py").write_text(SHOP); rows, gate = [], []
    def follow(workload, start, then, wait=True):
        out = d / "trace"; p = subprocess.Popen(["strace", "-f", "-qq", "-s", "200", "-e", "trace=execve,clone,clone3,vfork,fork", "-o", out, *start], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if wait: p.stdout.readline()
        kids = lambda pid: [int(x) for x in open(f"/proc/{pid}/task/{pid}/children").read().split()]; top = kids(p.pid)[0] if wait else None; open_door = bool(top) and listens(top)
        then(); time.sleep(0.5)
        if top: os.kill(top, signal.SIGTERM)
        p.wait(); text = out.read_text(); names, parent, ran = {}, {}, []
        for l in text.splitlines():
            m = re.match(r"(\d+)\s+(.*)", l); pid, l = m[1], m[2]
            if c := re.search(r"(?:clone3?|vfork|fork)(?:\(| resumed).*= (\d+)$", l): parent[c[1]] = pid
            if (x := re.match(r'execve\("([^"]+)", (\[.*?\]), ', l)) and "ENOENT" not in l: ran.append((pid, x[1], json.loads(x[2])))
        for pid, path, a in ran:
            if pid in names: continue  # we keep the first program of each process
            if pid in parent: mum = parent[pid]; rows.append((workload, {"workload": workload, "parent": names.get(mum, "?"), "parent_listens_for_visitors": open_door and mum == str(top), "program": path.rsplit("/", 1)[-1], "command": " ".join(a)[:60]}))
            names[pid] = path.rsplit("/", 1)[-1]
    def visit(what, verb, path, body=None, code=None):
        c = http.client.HTTPConnection("127.0.0.1", 18080, timeout=5); c.request(verb, path, body); s = c.getresponse().status; c.close(); gate.append((what, {"time": iso(), "client": "203.0.113.200" if "scanner" in what else "198.51.100.77" if "stranger" in what else "192.0.2.10", "method": verb, "path": path, "bytes": len(body or ""), "status": s}))
    py = [sys.executable, "-S", str(d / "shop.py"), "127.0.0.1"]; out = []
    def one(what, *a, **k): n = len(rows); follow(*a, **k); out.extend(("the shell starts the next program" if not e["parent_listens_for_visitors"] and "script" not in what else what, e) for _, e in rows[n:])
    one("the web service started a shell", "shop", py, lambda: visit("a stranger sends a picture", "POST", "/picture", "x" * 41))
    one("the web service started a program without a shell", "shop", py, lambda: visit("a stranger sends a small picture", "POST", "/picture/small", "x" * 17))
    one("the web service makes a PDF, as every day", "shop", py, lambda: visit("a customer wants an invoice", "GET", "/invoice.pdf"))
    one("nothing", "shop", py, lambda: (visit("a customer looks at a page", "GET", "/"), visit("a scanner writes the name of a shell", "GET", "/search?q=/bin/sh")))
    one("a nightly script starts its tools", "nightly-report", ["/bin/sh", "-c", "/bin/sh -c id >/dev/null; true"], lambda: time.sleep(0.3), wait=False)
    # The same shop, started through a link with the name java. The kernel says who listens, and the name says nothing.
    link = d / "java"; link.symlink_to(os.path.realpath(sys.executable)); env = os.environ.get("PYTHONHOME"); os.environ["PYTHONHOME"] = sys.base_prefix
    one("a Java service started a shell", "stock", [str(link), "-S", str(d / "shop.py"), "127.0.0.1"], lambda: visit("a stranger sends a picture", "POST", "/picture", "x" * 41)); os.environ.pop("PYTHONHOME"); env and os.environ.update(PYTHONHOME=env)
    save("035-service-that-ran-a-shell", "starts.jsonl", "x", out); save("035-service-that-ran-a-shell", "gateway.jsonl", "g", gate)


# ---- 36: two kinds of doors
def authority(d, name):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", f"/CN={name}", "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.pem"], check=True, capture_output=True)


def identity(d, ca, who, ns="shop"):
    f = f"{d}/{ca}-{who}"; subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/O=lab", "-keyout", f + ".key", "-out", f + ".csr"], check=True, capture_output=True)
    pathlib.Path(f + ".ext").write_text(f"subjectAltName=critical,URI:spiffe://cluster.local/ns/{ns}/sa/{who}\n"); subprocess.run(["openssl", "x509", "-req", "-in", f + ".csr", "-CA", f"{d}/{ca}.pem", "-CAkey", f"{d}/{ca}.key", "-CAcreateserial", "-days", "1", "-extfile", f + ".ext", "-out", f + ".pem"], check=True, capture_output=True)
    return f + ".pem", f + ".key"


def case_36():
    d = tempfile.mkdtemp(); authority(d, "mesh"); authority(d, "other"); rows = []; now = {}
    def side(server, who, ca="mesh"):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT); c.load_cert_chain(*identity(d, ca, who)); c.load_verify_locations(f"{d}/mesh.pem"); c.check_hostname = False; c.verify_mode = ssl.CERT_REQUIRED; return c
    def answer(h, body): now["line"] = {"time": iso(), "source_address": seen(h.client_address[0]), "source_workload": NAME.get(h.client_address[0], "unknown"), "destination_workload": h.server.name, "method": h.command, "path": h.path, "tls": h.tls, "peer_identity": h.peer, "status": 200, "refused_because": None}; return 200
    door, shut = Service("payments", answer, side(True, "payments")), Service("ledger", answer, side(True, "ledger"), plain=False); orders, liar = side(False, "orders"), side(False, "orders", "other")
    def go(what, who, to, path, context=None):
        now.clear(); s = {"payments": door, "ledger": shut}[to]; s.refusals.clear()
        with contextlib.suppress(OSError, http.client.HTTPException): call(who, to, path, context=context)
        time.sleep(0.1); line = now.get("line") or {"time": iso(), "source_address": seen(IP[who]), "source_workload": who, "destination_workload": to, "method": None, "path": None, "tls": "none" if s.refusals[0][1] == "PLAIN_TEXT" else "failed", "peer_identity": None, "status": 0, "refused_because": "plain text" if s.refusals[0][1] == "PLAIN_TEXT" else "certificate"}
        if line["source_workload"] == "unknown" or who == "unknown": line["source_workload"] = None
        rows.append((what, line))
    for i in range(3): go("two services with certificates", "orders", "payments", f"/pay/{i + 1}", orders)
    for _ in range(2): go("a health check of the node", "node", "payments", "/healthz")
    for i in range(2): go("the old invoice service, not in the mesh yet", "invoice-old", "payments", f"/pay/{i + 1}")
    go("the web pod reads payments in plain text", "web", "payments", "/pay/1"); go("an address without a name reads payments", "unknown", "payments", "/pay/2"); go("somebody works inside the old invoice service", "invoice-old", "payments", "/pay/3")
    go("refused: a certificate that we did not sign", "web", "payments", "/pay/1", liar); go("refused: plain text at a strict door", "web", "ledger", "/book/1"); save("036-call-without-a-certificate", "access.jsonl", "a", rows); door.shutdown(); shut.shutdown()


# ---- 37: the route behind the path
def case_37():
    rows = []; now = {}
    def answer(h, body):
        raw = h.requestline.split()[1]; p = re.sub(r"/+", "/", urllib.parse.unquote(raw)).lower(); who = NAME[h.client_address[0]]
        route = "/admin/export" if p == "/admin/export" else "/admin/health" if p == "/admin/health" else "/orders/{id}" if re.fullmatch(r"/orders/\d+", p) else None; code = 404 if not route else 403 if who == "gateway" and route.startswith("/admin") else 200
        now["line"] = {"time": iso(), "caller": who, "service": "orders", "method": h.command, "path": raw, "route": route, "status": code, "bytes": {"/admin/export": 48210, "/orders/{id}": 312}.get(route, 3) if code == 200 else 0}; return code
    s = Service("orders", answer)
    for what, who, path in [("the back office exports, as every week", "backoffice", "/admin/export"), ("the monitor looks at the admin page", "monitor", "/admin/health"), ("a customer reads an order", "gateway", "/orders/7"), ("a customer reads an order", "gateway", "/orders/8"), ("refused: from the internet", "gateway", "/admin/export"),
                            ("the recommendations service exports all orders", "recommendations", "/admin/export"), ("the same route, with two slashes", "recommendations", "//admin/export"), ("the same route, with a capital letter", "recommendations", "/Admin/export"), ("somebody works inside the back office", "backoffice", "/admin/export")]:
        call(who, "orders", path); rows.append((what, now.pop("line")))
    s.shutdown(); save("037-admin-route-from-inside", "routes.jsonl", "r", rows)


# ---- 38: one token, many services
def case_38():
    import jwt
    key, rows = secrets.token_hex(32), []; issue = lambda n, aud, seconds=600: jwt.encode({"iss": "login", "sub": "customer-17", "aud": aud, "jti": n, "exp": int(time.time()) + seconds}, key, "HS256"); STRICT = {"ledger"}; label = [""]
    def answer(h, body):
        t = h.headers["Authorization"][7:]; c = jwt.decode(t, key, ["HS256"], options={"verify_aud": False, "verify_exp": False}); me, inside = h.server.name, h.server.name in c["aud"]; late = c["exp"] < time.time(); code = 401 if late or (me in STRICT and not inside) else 200
        rows.append((label[0] if me != "orders" and me != "payments" or NAME[h.client_address[0]] == "orders" and h.path == "/refund" else label[0] + ": one service further", {"time": iso(), "caller": NAME[h.client_address[0]], "service": me, "path": h.path, "user": c["sub"], "token": c["jti"], "audience": c["aud"], "service_is_in_audience": inside, "expired": late, "status": code, "trace": h.headers["X-Trace"]}))
        if code == 200:
            nxt = {("shop", "/buy"): "orders", ("orders", "/buy"): "payments"}.get((me, h.path))
            if nxt: call(me, nxt, h.path, "POST", {"Authorization": "Bearer " + (issue(c["jti"] + "-" + nxt, [nxt]) if h.headers.get("X-Exchange") else t), "X-Trace": h.headers["X-Trace"], **({"X-Exchange": "1"} if h.headers.get("X-Exchange") else {})})
        return code
    S = [Service(n, answer) for n in ("shop", "orders", "payments", "accounts", "ledger")]
    def go(what, who, to, path, tok, more=None): label[0] = what; call(who, to, path, "POST", {"Authorization": "Bearer " + tok, "X-Trace": secrets.token_hex(8), **(more or {})})
    for i in (1, 2): go("a customer buys, and the token goes with it", "gateway", "shop", "/buy", issue(f"token-{i}", ["shop"]))
    go("a customer buys, and each service gets its own token", "gateway", "shop", "/buy", issue("token-3", ["shop"]), {"X-Exchange": "1"})
    t = issue("token-4", ["shop"]); go("a customer reads the newsletter", "gateway", "shop", "/read", t); go("the newsletter service uses his token at accounts", "newsletter", "accounts", "/export", t); go("refused: this service reads the audience", "newsletter", "ledger", "/book", t)
    go("refused: a token that is too old", "gateway", "shop", "/buy", issue("token-5", ["shop"], -5)); t = issue("token-6", ["shop"]); go("a customer reads a page", "gateway", "shop", "/read", t); go("somebody inside orders uses the token at payments", "orders", "payments", "/refund", t)
    for s in S: s.shutdown()
    save("038-token-travelled-too-far", "calls.jsonl", "c", rows)


# ---- 39: who calls whom
def case_39():
    rows = []; now = {}
    def answer(h, body): return 200
    S = [Service(n, answer) for n in ("shop", "orders", "payments", "mail")]; USUAL = [("gateway", "shop"), ("shop", "orders"), ("orders", "payments"), ("orders", "mail"), ("newsletter", "mail"), ("monitor", "shop"), ("monitor", "orders"), ("monitor", "payments")]
    def go(what, day, who, to):
        try: call(who, to, timeout=2); ok = True
        except OSError: ok = False
        rows.append((what, {"time": iso(), "day": day, "caller": who, "callee": to, "answered": ok}))
    for day in range(1, 8):
        for a, b in USUAL: go("an ordinary day" if day > 1 else "the first day", day, a, b)
        if day in (1, 7): go("the weekly report" if day > 1 else "the first day", day, "report", "orders")
        if day == 6: go("a new service starts its work", day, "gift", "orders"); go("a new service starts its work", day, "gift", "mail")
    go("the newsletter calls payments", 7, "newsletter", "payments"); go("the mail service calls orders", 7, "mail", "orders"); go("refused: the newsletter tries the ledger", 7, "newsletter", "ledger"); go("a new service of the thief calls payments", 7, "unknown", "payments"); go("somebody inside orders calls payments", 7, "orders", "payments")
    for _, e in rows: e["caller"] = "cache-helper" if e["caller"] == "unknown" else e["caller"]
    for s in S: s.shutdown()
    save("039-path-nobody-designed", "calls.jsonl", "c", rows)


# ---- 40: doors. One second of the recording becomes one minute in the log, and the page says so.
def case_40():
    openers = {}
    SIX = ("shop", "orders", "payments", "mail", "accounts", "ledger")
    for n in (*SIX, *[f"service-{i}" for i in range(30, 36)]): s = socket.create_server((IP[n], PORT), backlog=64); openers[n] = s; threading.Thread(target=lambda s=s: [s.accept()[0].close() for _ in iter(int, 1)], daemon=True).start()
    ALL = [n for n in IP if n.startswith("service-")][:28] + list(openers); rows = []; t0 = time.time(); lock = threading.Lock()
    def knock(what, who, to):
        t = time.time(); s = socket.socket(); s.settimeout(2); s.bind((IP[who], 0))
        try: s.connect((IP[to], PORT)); ok = True
        except OSError: ok = False
        s.close()
        with lock: rows.append((what, {"time": iso(t0 + (t - t0) * 60), "source_workload": who, "destination": seen(IP[to]), "port": 8080, "answered": ok}))
    def slow():
        for to in ALL[:12]: knock("one door every eleven minutes", "gift", to); time.sleep(11)
    w = threading.Thread(target=slow); w.start()
    for to in ALL: knock("every door in a minute", "web", to)
    for _ in range(3): [knock("the monitor visits the open doors", "monitor", to) for to in openers]; time.sleep(1)
    for _ in range(80): knock("a service whose database is down", "report", "service-40"); time.sleep(0.05)
    for to in ("shop", "orders", "service-01"): knock("a service looks for its neighbors", "newsletter", to)
    for to in SIX: knock("only the doors that are open", "backoffice", to)
    w.join(); rows.sort(key=lambda r: r[1]["time"]); save("040-knocked-on-every-door", "connections.jsonl", "k", [(w + ": one connection", e) for w, e in rows])


# ---- 41: a real queue
class Redis:
    def __init__(self, port): self.s = socket.create_connection(("127.0.0.1", port), 5); self.f = self.s.makefile("rb")
    def __call__(self, *a): self.s.sendall(b"*%d\r\n" % len(a) + b"".join(b"$%d\r\n%s\r\n" % (len(x), x) for x in (str(y).encode() for y in a))); return self.read()
    def read(self):
        l = self.f.readline().rstrip(b"\r\n"); k, v = l[:1], l[1:]
        if k == b"-": raise RuntimeError(v.decode())
        if k == b"$": return None if v == b"-1" else self.f.read(int(v) + 2)[:-2].decode()
        if k == b"*": return None if v == b"-1" else [self.read() for _ in range(int(v))]
        return v.decode()


def case_41():
    d = tempfile.mkdtemp(); q = subprocess.Popen(["redis-server", "--port", "16399", "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--dir", d], stdout=subprocess.DEVNULL); time.sleep(1.5); produced, consumed = [], []
    try:
        r = Redis(16399); r("XGROUP", "CREATE", "refunds", "bank", "0", "MKSTREAM"); digest = lambda o, a: hashlib.sha256(f"{o}|{a}".encode()).hexdigest()[:16]
        def produce(what, who, order, amount, trace, note=True):
            i = r("XADD", "refunds", "*", "order", order, "amount", amount, "trace", trace or "")
            if note: produced.append((what, {"time": iso(), "log": "producer", "producer": who, "queue": "refunds", "message": i, "trace": trace, "order": order, "content": digest(order, amount)}))
            return i
        def consume(what, start=">", ack=True):
            _, [[i, f]] = r("XREADGROUP", "GROUP", "bank", "bank-1", "COUNT", 1, "STREAMS", "refunds", start)[0]; f = dict(zip(f[::2], f[1::2])); good = re.fullmatch(r"\d+\.\d\d", f["amount"]) is not None
            consumed.append((what, {"time": iso(), "log": "consumer", "consumer": "bank", "queue": "refunds", "message": i, "trace": f["trace"] or None, "order": f["order"], "content": digest(f["order"], f["amount"]), "error": None if good else "amount is not a number"}))
            if ack: r("XACK", "refunds", "bank", i)
        T = lambda: secrets.token_hex(16); w = "a refund from the shop"
        for n, a in ((1001, "12.50"), (1002, "80.00"), (1003, "7.25")): produce(w, "refund-service", n, a, T()); consume(w)
        w = "a refund that was read twice"; produce(w, "refund-service", 1004, "19.90", T()); consume(w, ack=False); consume(w, start="0")
        w = "the old import, which writes no trace"; produce(w, "old-import", 1005, "33.00", None); consume(w); w = "the shop sent a broken amount"; produce(w, "refund-service", 1006, "ten", T()); consume(w)
        w = "a message that nobody produced"; produce(w, "", 1007, "940.00", T(), note=False); consume(w); w = "a message with a copied trace"; produce(w, "", 1002, "880.00", produced[1][1]["trace"], note=False); consume(w)
        w = "somebody works inside the refund service"; produce(w, "refund-service", 1008, "910.00", T()); consume(w); r.s.close()
    finally: q.terminate(); q.wait()
    save("041-message-nobody-produced", "messages.jsonl", "m", [(w + (": what the producer wrote" if e["log"] == "producer" else ": what the bank read"), e) for w, e in sorted(produced + consumed, key=lambda x: x[1]["time"])])


# ---- 42: one caller that does not wait
def case_42():
    lock, gate = threading.Lock(), threading.Semaphore(4); count, rows = {}, []
    def answer(h, body):
        if not gate.acquire(timeout=3): return 503
        try: time.sleep(0.6 if h.path == "/all" else 0.02); return 200
        finally: gate.release()
    s = Service("catalog", answer); FORTY = [f"service-{i + 1:02d}" for i in range(40)]
    def ask(run, who, tries, path="/item", timeout=0.35, pause=0.05):
        for n in range(tries):
            with lock: c = count.setdefault((run, who), {"calls": 0, "retries": 0, "errors": 0}); c["calls"] += 1; c["retries"] += n > 0
            try:
                if call(who, "catalog", path, timeout=timeout)[0] == 200: return
            except OSError: pass
            with lock: c["errors"] += 1
            time.sleep(pause)
    def day(run, extra=(), visits=3, first=0):
        ts = [threading.Thread(target=lambda w=w: [(ask(run, w, 2), time.sleep(0.25)) for _ in range(visits)]) for w in FORTY] + [threading.Thread(target=lambda: [(ask(run, "export", 2), time.sleep(0.2)) for _ in range(4)])] + [threading.Thread(target=f, args=(run,)) for f in extra]
        ts.append(threading.Thread(target=lambda: [(ask(run, "gateway", 2, pause=0.02), time.sleep(0.02)) for _ in range(120 if run == "a sale" else 12)]))
        for t in ts[-len(extra) - 2:]: t.start()
        time.sleep(0.3)
        for t in ts[:40]: t.start(); time.sleep(0.02)
        for t in ts: t.join()
    storm = lambda run: [t.join() for t in [(lambda t: (t.start(), t)[1])(threading.Thread(target=lambda: ask(run, "export", 14, "/all", 0.3, 0))) for _ in range(12)]]
    heavy = lambda run: [t.join() for t in [(lambda t: (t.start(), t)[1])(threading.Thread(target=lambda: [ask(run, "search", 1, "/all", 8, 0) for _ in range(4)])) for _ in range(10)]]
    brief = lambda run: [ask(run, "report", 3, timeout=0.004, pause=0.05) for _ in range(6)]
    for n in (1, 2, 3): day(f"day {n}")
    day("a sale"); day("a release", [brief]); day("the storm", [storm]); day("few and heavy", [heavy]); s.shutdown()
    for i, run in enumerate(["day 1", "day 2", "day 3", "a sale", "a release", "the storm", "few and heavy"], 1):
        for (r, who), c in count.items():
            if r == run: rows.append(({"export": {"the storm": "the caller that does not wait"}, "report": {"a release": "a service just after its release"}, "search": {"few and heavy": "few calls, and each one is heavy"}, "gateway": {"a sale": "the edge on the day of the sale"}}.get(who, {}).get(run) or
                                      ("a service that suffers in the storm" if run == "the storm" and c["errors"] else "a service that suffers under the heavy calls" if run == "few and heavy" and c["errors"] else "an ordinary caller"), {"run": i, "caller": who, "callee": "catalog", **c}))
    save("042-one-slow-caller", "counts.jsonl", "n", [(w + ": the counts", e) for w, e in rows])


if __name__ == "__main__":
    for n in [int(x) for x in sys.argv[1:]] or range(35, 43): globals()[f"case_{n}"](); make_rows.make(n)
