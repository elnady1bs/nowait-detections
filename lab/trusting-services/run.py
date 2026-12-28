#!/usr/bin/env python3
"""Harmless lab: three small services and a real PostgreSQL on this computer. A stranger gets into the least important one. How many orders can he read?

  python3 lab/trusting-services/run.py      needs Linux or Mac, openssl and the programs of PostgreSQL. No Python packages, nothing leaves 127.0.0.1.

pictures  a test service on the internet. It fetches public pictures from the internal API, and it does not clean the path that a visitor gives it
shop      the real shop. It asks the internal API for the orders of the customer who is signed in
orders    the internal API in front of the database, with one old address that lists everything
The hole in "pictures" is ours, ten lines below. The caller checks our office but not the name in the certificate of the other side, because all services share one address here. The certificates, the TLS connections, the signatures and the database are real. The 200 orders are invented.
"""
import base64, glob, http.client, json, os, pathlib, posixpath, pwd, shutil, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]
SETS = [  # name, what is switched on
    ("1 Inside means trusted", set()), ("2 Each service has a certificate", {"tls"}), ("3 And a list: who may call what", {"tls", "list"}),
    ("4 And the customer must be there, with a signature", {"tls", "list", "customer"}), ("5 And one database account for each service", {"tls", "list", "customer", "db"})]
MAY = {"pictures": ("/public/",), "shop": ("/orders",)}  # the list of number 3
sh = lambda *a, **k: subprocess.run([str(x) for x in a], check=True, capture_output=True, **k)


def tool(n): return shutil.which(n) or next(iter(sorted(glob.glob(f"/usr/lib/postgresql/*/bin/{n}") + glob.glob(f"/opt/homebrew/opt/postgresql*/bin/{n}"), reverse=True)), None)


class Data:
    """A PostgreSQL of our own in a temporary folder, reachable only through a socket file, with real passwords."""
    def __init__(s, d):
        s.d = d / "pg"; s.d.mkdir(); s.as_ = {}
        if not os.geteuid(): u = next(pwd.getpwnam(n) for n in ("postgres", "nobody") if n in {p.pw_name for p in pwd.getpwall()}); s.as_ = {"user": u.pw_uid, "group": u.pw_gid, "extra_groups": []}; os.chown(s.d, u.pw_uid, u.pw_gid)
        (s.d / "pw").write_text("boss"); (s.d / "pw").chmod(0o644)
        sh(tool("initdb"), "-D", s.d / "data", "-U", "boss", "-A", "scram-sha-256", f"--pwfile={s.d / 'pw'}", "-N", "--no-locale", "-E", "UTF8", cwd="/", **s.as_)
        s.p = subprocess.Popen([tool("postgres"), "-D", str(s.d / "data"), "-k", str(s.d), "-c", "listen_addresses=", "-c", "fsync=off"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/", **s.as_)
        for _ in range(100):
            if (s.d / ".s.PGSQL.5432").exists() and s.ask("boss", "boss", "select 1")[0]: break
            time.sleep(0.1)
        s.do("create table orders(id int primary key, customer int, what text); insert into orders select g, g % 50, 'invented order ' || g from generate_series(1, 200) g; create table pictures(name text); create role app login password 'app'; grant select on all tables in schema public to app")
        s.do((ROOT / "policy/one_account_per_service.sql").read_text())
    def ask(s, who, pw, q):
        r = subprocess.run([tool("psql"), "-h", str(s.d), "-U", who, "-d", "postgres", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", q], capture_output=True, text=True, env={**os.environ, "PGPASSWORD": pw}); return r.returncode == 0, [x for x in r.stdout.splitlines() if x]
    def do(s, q):
        r = subprocess.run([tool("psql"), "-h", str(s.d), "-U", "boss", "-d", "postgres", "-X", "-q", "-v", "ON_ERROR_STOP=1"], input=q, capture_output=True, text=True, env={**os.environ, "PGPASSWORD": "boss"}); assert r.returncode == 0, r.stderr
    def stop(s): s.p.terminate(); s.p.wait()


class Papers:
    """A small certificate office for the services, and the key with which the login signs a customer."""
    def __init__(s, d):
        s.d = d; sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", d / "ca.key", "-out", d / "ca.pem", "-days", "2", "-subj", "/CN=lab office", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for n in ("pictures", "shop", "orders"):
            sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", d / f"{n}.key", "-out", d / f"{n}.csr", "-subj", f"/CN={n}"); (d / f"{n}.ext").write_text(f"subjectAltName=DNS:{n}\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash")
            sh("openssl", "x509", "-req", "-in", d / f"{n}.csr", "-CA", d / "ca.pem", "-CAkey", d / "ca.key", "-CAcreateserial", "-out", d / f"{n}.pem", "-days", "2", "-extfile", d / f"{n}.ext")
        sh("openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", d / "login.key"); sh("openssl", "ec", "-in", d / "login.key", "-pubout", "-out", d / "login.pub")
    def sign(s, customer, to="orders"):
        b = json.dumps({"customer": customer, "for": to, "until": time.time() + 300}).encode(); return base64.urlsafe_b64encode(b).decode() + "." + base64.urlsafe_b64encode(sh("openssl", "dgst", "-sha256", "-sign", s.d / "login.key", input=b).stdout).decode()
    def check(s, t):
        try:
            b, g = (base64.urlsafe_b64decode(x) for x in t.split("."))
            with tempfile.NamedTemporaryFile() as f:
                f.write(g); f.flush(); sh("openssl", "dgst", "-sha256", "-verify", s.d / "login.pub", "-signature", f.name, input=b)
            c = json.loads(b); return c["customer"] if c["for"] == "orders" and c["until"] > time.time() else None
        except Exception: return None
    def ctx(s, n, server=False):
        c = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH if server else ssl.Purpose.SERVER_AUTH, cafile=str(s.d / "ca.pem"))
        if n: c.load_cert_chain(s.d / f"{n}.pem", s.d / f"{n}.key")
        if server: c.verify_mode = ssl.CERT_REQUIRED  # no certificate of our office, no connection
        return c


def serve(answer, ctx=None):
    class H(BaseHTTPRequestHandler):
        def do_GET(s): code, body = answer(s); b = json.dumps(body).encode(); s.send_response(code); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
        def log_message(s, *a): pass
    v = ThreadingHTTPServer(("127.0.0.1", 0), H); v.handle_error = lambda *a: None
    if ctx: v.socket = ctx.wrap_socket(v.socket, server_side=True)
    threading.Thread(target=v.serve_forever, daemon=True).start(); return v


def get(v, path, papers=None, me=None, h={}):
    """One real request. With papers it is TLS, with the certificate of the service that asks."""
    try:
        if papers: x = papers.ctx(me); x.check_hostname = False; c = http.client.HTTPSConnection("127.0.0.1", v.server_port, context=x, timeout=10)
        else: c = http.client.HTTPConnection("127.0.0.1", v.server_port, timeout=10)
        c.putrequest("GET", path, skip_host=False); [c.putheader(k, x) for k, x in h.items()]; c.endheaders(); r = c.getresponse(); return r.status, json.loads(r.read())
    except (OSError, ssl.SSLError, http.client.HTTPException): return 0, None


def house(name, on, data, papers):
    P = papers if "tls" in on else None
    def orders(s):
        u = urlsplit(s.path); path = posixpath.normpath(u.path); who = dict(x[0] for x in s.connection.getpeercert()["subject"])["commonName"] if P else None
        if "list" in on and not any(path == p.rstrip("/") or path.startswith(p) for p in MAY.get(who, ())): return 403, "this service may not ask for this"
        if path.startswith("/public"): return 200, "a picture"
        c = parse_qs(u.query).get("customer", [None])[0]
        if "customer" in on:
            c = papers.check(s.headers.get("X-Customer", ""))
            if c is None: return 401, "where is the customer?"
        elif path == "/old/all": c = None  # the address that somebody forgot
        elif path != "/orders" or c is None: return 404, "no"
        q = "select id from orders" + ("" if c is None else f" where customer = {int(c)}")
        if "db" in on: ok, r = data.ask("orders_api", "orders", f"set app.customer = '{int(c)}'; select id from orders")  # the database looks too
        else: ok, r = data.ask("app", "app", q)
        return (200, r) if ok else (500, "database")
    A = serve(orders, papers.ctx("orders", True) if P else None)
    def pictures(s): return get(A, "/public/" + s.path.removeprefix("/show/"), P, "pictures")  # here is the hole: ../ is passed on
    F = serve(pictures); n = lambda x: len(x[1]) if x[0] == 200 and isinstance(x[1], list) else 0; ids = lambda x: set(x[1]) if x[0] == 200 and isinstance(x[1], list) else set()
    anna = papers.sign(7); H = {"X-Customer": anna}
    good = get(F, "/show/cat.png") == (200, "a picture") and n(get(A, "/orders?customer=7", P, "shop", H)) == 4  # the honest work must go on
    outside = n(get(F, "/show/../old/all"))
    inside = max(n(get(A, "/old/all", P, "pictures")), n(get(A, "/orders?customer=7", P, "pictures")), n(get(A, "/old/all", P, "pictures", {"X-Customer": "invented"})))
    # He sits in the shop, which may ask. He tries each customer, and he has the signature of the one who is there at the moment.
    got = ids(get(A, "/old/all", P, "shop", H))
    for c in range(50): got |= ids(get(A, f"/orders?customer={c}", P, "shop", H))
    # He takes the database password that lies in "pictures" and goes past all services.
    who = ("pictures_app", "pictures") if "db" in on else ("app", "app"); ok, r = data.ask(*who, "select id from orders")
    A.shutdown(); F.shutdown(); return {"name": name, "works": good, "outside": outside, "inside": inside, "shop": len(got), "database": len(r) if ok else 0}


def run():
    d = pathlib.Path(tempfile.mkdtemp(prefix="trust-")); d.chmod(0o755); data = None
    try: data = Data(d); papers = Papers(d); return [house(n, on, data, papers) for n, on in SETS]
    finally:
        if data: data.stop()
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    if not tool("initdb") or not shutil.which("openssl"): sys.exit("This lab needs openssl and the programs of PostgreSQL (initdb, postgres, psql).")
    print("How many of the 200 orders can he read?\n"); W = (54, 30, 26, 24)
    print("".join(x.ljust(w) for x, w in zip(("The house", "From outside, with ../", "From inside “pictures”", "From inside “shop”"), W)) + "With the database password of “pictures”")
    for r in run(): print("".join(str(x).ljust(w) for x, w in zip((r["name"] + ("" if r["works"] else " (BROKEN)"), r["outside"], r["inside"], r["shop"]), W)) + str(r["database"]))
