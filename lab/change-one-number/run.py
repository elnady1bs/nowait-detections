#!/usr/bin/env python3
"""Harmless lab: a small shop with six doors and a real PostgreSQL on this computer. Customer 7 is signed in and changes one number. Whose invoices does he get?

  python3 lab/change-one-number/run.py      needs Linux or Mac and the programs of PostgreSQL. No Python packages, nothing leaves 127.0.0.1.

The 200 invoices are invented, four for each of 50 customers. The login is a fixed text for each customer, because this lab is about the question after the login. The holes are ours.
"""
import http.client, importlib.util, json, pathlib, re, shutil, socket, struct, sys, tempfile, threading, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[2]
def load(f): s = importlib.util.spec_from_file_location(pathlib.Path(f).stem + "_m", ROOT / f); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
base, two = load("lab/trusting-services/run.py"), load("policy/two_customers.py")
ME, N = 7, 200
DOORS = [("read", "GET", "/invoices/{id}"), ("as a file", "GET", "/invoices/{id}/file"), ("change", "POST", "/invoices/{id}/address"), ("list", "GET", "/invoices?customer={customer}"), ("many at once", "POST", "/invoices/many"), ("old version", "GET", "/v1/invoice?no={id}")]
HOUSES = [  # name, where is the question "is this yours?", random ids
    ("1 You are signed in, that is enough", "nowhere", False), ("2 Long random ids, no question", "nowhere", True), ("3 The question at the main door only", "main", False),
    ("4 The question in one place for all doors", "all", False), ("5 No question in the program, a rule in the database, and the program owns the table", "owner", False), ("6 The same rule, and the program does not own the table", "rows", False)]


class Line:
    """One open connection to PostgreSQL, spoken by hand: login by socket file, simple questions. It stays open, like in a real program."""
    def __init__(s, folder, user):
        s.s = socket.socket(socket.AF_UNIX); s.s.connect(str(folder / ".s.PGSQL.5432")); s.f = s.s.makefile("rb"); b = b"user\0" + user.encode() + b"\0database\0postgres\0\0"; s.s.sendall(struct.pack("!ii", len(b) + 8, 196608) + b); s.lock = threading.Lock(); s.read()
    def read(s):
        rows, bad = [], None
        while True:
            k = s.f.read(1); b = s.f.read(struct.unpack("!i", s.f.read(4))[0] - 4)
            if k == b"D":
                n, p, r = struct.unpack("!h", b[:2])[0], 2, []
                for _ in range(n): z = struct.unpack("!i", b[p:p + 4])[0]; p += 4; r.append(None if z < 0 else b[p:p + z].decode()); p += max(z, 0)
                rows.append(r)
            elif k == b"E": bad = b.decode(errors="replace")
            elif k == b"Z": break
            elif k == b"": raise OSError("closed")
        if bad: raise ValueError(bad)
        return rows
    def ask(s, q):
        with s.lock: b = q.encode() + b"\0"; s.s.sendall(b"Q" + struct.pack("!i", len(b) + 4) + b); return s.read()


class Data(base.Data):
    def __init__(s, d):
        super().__init__(d); hba = s.d / "data/pg_hba.conf"; hba.write_text("local all all trust\n"); s.do("select pg_reload_conf()")
        s.do(f"create role program login nosuperuser; create table invoices(id int primary key, ref uuid unique, customer int, address text); insert into invoices select g, md5('lab' || g)::uuid, g % 50, 'invented street ' || g from generate_series(1, {N}) g; grant select, update on invoices to program; create table backup as table invoices")
    def stop(s): s.p.send_signal(2); s.p.wait()  # do not wait for our open connections
    def fresh(s, how):
        s.do("drop table if exists invoices cascade; create table invoices as table backup; alter table invoices add primary key (id); drop role if exists shop_api; grant select, update on invoices to program")
        if how in ("owner", "rows"):
            t = (ROOT / "policy/every_row_asks_for_its_owner.sql").read_text()
            if how == "owner": t = re.sub(r"alter table invoices force.*\n", "", t).replace("to shop_api\n  using", "\n  using") + "alter table invoices owner to program;"  # the two mistakes: no FORCE, and the program is the owner
            s.do(t)
        return Line(s.d, "shop_api" if how == "rows" else "program")


def house(how, rand, line):
    key = "ref" if rand else "id"
    good = (lambda x: bool(re.fullmatch(r"[0-9a-f-]{36}", str(x)))) if rand else (lambda x: bool(re.fullmatch(r"\d{1,9}", str(x))))
    def db(q, me):
        if how in ("owner", "rows"): return [r for r in line.ask(f"begin; select set_config('app.customer', '{int(me)}', true); {q}; commit") if len(r) == 3]
        return [r for r in line.ask(q) if len(r) == 3]
    def answer(h, body):
        m = re.fullmatch(r"customer-(\d+)", h.headers.get("Authorization", ""))
        if not m: return 401, "who are you?"
        me = int(m[1]); u = urlsplit(h.path); q = parse_qs(u.query); own = f" and customer = {me}" if how == "all" else ""; pick = "id, customer, address"
        def one(x, check=False, sql="select {p} from invoices where {k} = '{x}'{o}"):
            if not good(x): return 404, "not found"
            r = db(sql.format(p=pick, k=key, x=x, o=own), me)
            if not r or (check and how == "main" and int(r[0][1]) != me): return 404, "not found"
            return 200, [int(r[0][0])]
        if u.path == "/invoices/many" and h.command == "POST":
            x = [str(i) for i in json.loads(body or b"{}").get("ids", []) if good(i)][:N]; return 200, sorted(int(r[0]) for r in db(f"select {pick} from invoices where {key} in ({','.join(repr(i) for i in x)}){own}", me)) if x else []
        if m := re.fullmatch(r"/invoices/([\w-]+)", u.path): return one(m[1], True)
        if m := re.fullmatch(r"/invoices/([\w-]+)/file", u.path): return one(m[1])
        if (m := re.fullmatch(r"/invoices/([\w-]+)/address", u.path)) and h.command == "POST": return one(m[1], sql="update invoices set address = 'changed by " + str(me) + "' where {k} = '{x}'{o} returning {p}")
        if u.path == "/v1/invoice": return one(q.get("no", [""])[0])
        if u.path == "/invoices": c = q.get("customer", [str(me)])[0]; return (200, sorted(int(r[0]) for r in db(f"select {pick} from invoices where customer = {int(c)}{own}", me))) if c.isdigit() else (404, "not found")
        return 404, "not found"
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def go(s): code, x = answer(s, s.rfile.read(int(s.headers.get("Content-Length", 0)))); b = json.dumps(x).encode(); s.send_response(code); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
        do_GET = do_POST = go
        def log_message(s, *a): pass
        def setup(s): super().setup(); s.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    v = ThreadingHTTPServer(("127.0.0.1", 0), H); v.daemon_threads = True; threading.Thread(target=v.serve_forever, daemon=True).start(); return v


def walk(v, ids):
    """Customer 7 asks each door for each id. How many invoices of others does he get or change?"""
    c = http.client.HTTPConnection("127.0.0.1", v.server_port, timeout=20); H = {"Authorization": f"customer-{ME}", "Content-Type": "application/json"}; mine = {i for i in range(1, N + 1) if i % 50 == ME}; out = {}
    def ask(m, p, b=None): c.request(m, p, body=None if b is None else json.dumps(b), headers=H); r = c.getresponse(); x = json.loads(r.read()); return x if r.status == 200 and isinstance(x, list) else []
    for name, m, p in DOORS:
        got = set()
        if name == "list": [got.update(ask(m, p.replace("{customer}", str(k)))) for k in range(50)]
        elif name == "many at once": got.update(ask(m, p, {"ids": ids}) if ids else [])
        else: [got.update(ask(m, p.replace("{id}", str(i)), {} if m == "POST" else None)) for i in ids]
        out[name] = (len(got - mine), len(got & mine))
    return out


def warm_chair(d, right):
    """One connection, two visitors. Customer 7 leaves, and the program forgets to say who comes next."""
    d.fresh("rows"); l = Line(d.d, "shop_api"); l.ask(f"begin; select set_config('app.customer', '{ME}', {'true' if right else 'false'}); select id from invoices; commit"); return len(l.ask("select id from invoices"))


def run():
    f = pathlib.Path(tempfile.mkdtemp()); f.chmod(0o755); d = Data(f)
    try:
        refs = {int(a): b for a, b in Line(d.d, "boss").ask("select id, ref from invoices")}; R = []
        for name, how, rand in HOUSES:
            v = house(how, rand, d.fresh(how)); key = (lambda i: refs[i]) if rand else (lambda i: i); ids = [key(i) for i in range(1, N + 1)]
            count = walk(v, list(range(1, N + 1))); v.shutdown()
            v = house(how, rand, d.fresh(how)); known = walk(v, ids); v.shutdown()
            v = house(how, rand, d.fresh(how)); t = two.look({"url": f"http://127.0.0.1:{v.server_port}", "a": {"headers": {"Authorization": f"customer-{ME}"}, "own": {"id": key(ME), "customer": ME}}, "b": {"headers": {"Authorization": "customer-8"}, "own": {"id": key(8), "customer": 8}}, "doors": [{"name": n, "method": m, "path": p, **({"body": {"ids": ["{id}"]} if n == "many at once" else {}} if m == "POST" else {})} for n, m, p in DOORS]}); v.shutdown()
            R.append({"house": name, "count": count, "known": known, "test": {x["door"]: x["state"] for x in t}})
        return R, warm_chair(d, False), warm_chair(d, True)
    finally: d.stop(); shutil.rmtree(f, ignore_errors=True)


def main():
    if not base.tool("initdb"): sys.exit("PostgreSQL is needed: initdb was not found.")
    R, wrong, right = run(); names = [n for n, _, _ in DOORS]
    print(f"Customer {ME} is signed in. He owns 4 of {N} invoices. How many of the other {N - 4} does he get at each door, or change?\n")
    for title, k in (("He counts from 1 to 200", "count"), ("He has a list of all ids, for example from an old export", "known")):
        print(title); print(f"{'':<86}" + "".join(f"{n:<14}" for n in names))
        for r in R: print(f"{r['house']:<86}" + "".join(f"{r[k][n][0]:<14}" for n in names))
        print()
    print("Does the owner still get his own 4, at every door?"); [print(f"{r['house']:<86}{'yes' if all(x[1] == 4 for x in r['known'].values()) else 'NO'}") for r in R]
    print("\nWhat does the small test with two customers say (policy/two_customers.py, 18 requests)?"); [print(f"{r['house']:<86}" + "".join(f"{r['test'][n]:<14}" for n in names)) for r in R]
    print(f"\nThe warm chair: one connection, customer {ME} leaves, and the program forgets to say who comes next.\nThe customer was set for the whole connection: the next visitor sees {wrong} invoices of customer {ME}\nThe customer was set for one transaction:      the next visitor sees {right}")


if __name__ == "__main__":
    main()
