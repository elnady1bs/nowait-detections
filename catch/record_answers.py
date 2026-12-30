#!/usr/bin/env python3
"""Records the evidence for cases 65 to 74: services that ask other services, and an assistant that answers. Nothing leaves the computer.

  python3 catch/record_answers.py [65 66 ... 74]

Needs pip install playwright and a Chrome or Chromium (74).
The questions to a name server, the connections, the queries, the steps in the shop, the codes and the reports of the browser are real. The clock of the story is ours, except in 65 and 74. The names are invented.
There is no language model here. In 72 and 73 a small program plays the assistant, and case 71 is written by hand and says so. No text in this file is an order for an assistant: where a case needs one, there is a word in its place."""
import http.client, http.server, itertools, json, os, pathlib, random, re, secrets, shutil, socket, struct, sys, threading, time, unicodedata, urllib.parse
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import windows
from record_services import iso, save
from record_delivery import T0, at
PORT = 18152; DAY = 86400
T = lambda s: iso(T0 + s)


class Web(http.server.ThreadingHTTPServer):
    """A small server at one loopback address. answer(handler, body) gives (code, headers, bytes)."""
    daemon_threads = True; request_queue_size = 64
    def __init__(self, address, answer, port=PORT): self.answer = answer; super().__init__((address, port), Hand); threading.Thread(target=self.serve_forever, daemon=True).start()


class Hand(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)); code, head, out = self.server.answer(self, body); self.send_response(code)
        for k, v in {**head, "Content-Length": str(len(out))}.items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(out)
    do_POST = do_GET
    def log_message(self, *a): pass


flat = lambda t: "".join(c for c in unicodedata.normalize("NFKC", t).casefold() if c.isalnum())  # without gaps, hyphens and capital letters


def ask(address, path="/", verb="GET", body=None, head=None, port=PORT):
    c = http.client.HTTPConnection(address, port, timeout=5)
    try: c.request(verb, path, body, head or {}); r = c.getresponse(); return r.status, dict(r.getheaders()), r.read()
    finally: c.close()


def both(folder, name, letter, rows, kind, *more):
    """Saves the lines, and next to them the rows that catch/windows.py makes. A row has the kind of its last line."""
    label = {id(e): w for w, e in rows}; made = [(label[id(l[-1])], r) for _, l, r in kind([e for _, e in rows], *more)]
    save(folder, name, letter, [(w + ": one line", e) for w, e in rows]); save(folder, "rows.jsonl", "r", made)


# ---- 65: a preview of a link. A name server of our own answers, and the service asks it twice
def case_65():
    real = {**{f"203.0.113.{i}": f"127.41.0.{i}" for i in (10, 11, 12, 20, 66, 67, 200)}, **{f"10.244.7.{i}": f"127.42.7.{i}" for i in (5, 9)}}
    ZONE = {"news.example": ["203.0.113.10"], "pictures.example": ["203.0.113.11", "203.0.113.12"], "shop.example": ["10.244.7.9"], "short.example": ["203.0.113.66"], "two-faces.example": ["203.0.113.67", "10.244.7.5"], "once.example": ["203.0.113.67", "10.244.7.5"], "wiki.corp.example": ["10.244.7.5"], "door.corp.example": ["203.0.113.200"]}
    turn = {n: itertools.cycle(a) for n, a in ZONE.items()}; dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dns.bind(("127.41.0.53", PORT)); rows = []; OURS = ("shop.example",)
    def serve():
        while True:
            try: q, who = dns.recvfrom(512)
            except OSError: return
            i, parts = 12, []
            while q[i]: parts.append(q[i + 1:i + 1 + q[i]].decode()); i += 1 + q[i]
            a = next(turn[".".join(parts)]); dns.sendto(q[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:i + 5] + struct.pack(">HHHIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(a), who)
    threading.Thread(target=serve, daemon=True).start()
    def lookup(name):
        if re.fullmatch(r"[\d.]+", name): return name
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(secrets.token_bytes(2) + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1), ("127.41.0.53", PORT)); a = socket.inet_ntoa(s.recvfrom(512)[0][-4:]); s.close(); return a
    inside = lambda a: a.startswith(("10.", "127.", "169.254.", "192.168."))
    def page(h, body): return (302, {"Location": "http://wiki.corp.example/"}, b"") if h.headers["Host"] == "short.example" else (200, {}, b"a page\n" * 9)
    S = [Web(a, page) for a in real.values()]
    def preview(what, user, host, keep=False):
        """The service of the story. It asks for the address, checks it, and then the client asks again. keep: it uses the address that it checked."""
        came = None
        for hop in (1, 2):
            first = lookup(host); bad = hop == 1 and inside(first) and host not in OURS
            if bad: rows.append((what, {"time": iso(), "user": user, "host": host, "sent_on_by": came, "address_that_was_checked": first, "address_that_was_connected": None, "refused": True, "status": None, "bytes": 0})); return
            second = first if keep else lookup(host); code, head, out = ask(real[second], head={"Host": host}); w = what
            rows.append((w if not came and code != 302 or came else "the first page sends us on", {"time": iso(), "user": user, "host": host, "sent_on_by": came, "address_that_was_checked": first if hop == 1 else None, "address_that_was_connected": second, "refused": False, "status": code, "bytes": len(out)}))
            if code != 302: return
            came, host = host, urllib.parse.urlparse(head["Location"]).hostname
        time.sleep(0.02)
    for u in ("lina", "omar"): preview("an ordinary link", u, "news.example")
    preview("a page with two addresses of its own", "lina", "pictures.example"); preview("a link to our own shop, which stands inside", "omar", "shop.example"); preview("refused: the link itself is an inside address", "guest-3", "10.244.7.5")
    preview("the name has two answers, and the second one is inside", "guest-4", "two-faces.example"); preview("a page outside sends us to a page inside", "guest-5", "short.example"); preview("the service keeps the address that it checked", "guest-6", "once.example", keep=True)
    preview("a door of ours that trusts our own outside address", "guest-7", "door.corp.example")
    for s in S: s.shutdown()
    dns.close(); save("065-preview-asked-inside", "links.jsonl", "w", rows)


# ---- 66: orders with numbers that go up by one
def case_66():
    random.seed(66); owner = {n: f"customer-{random.randrange(1, 40):02d}" for n in range(5001, 5400)}; rows = []; clock = [0]; label = [""]
    owner.update({n: "big-buyer" for n in range(5200, 5260)}); strict = [False]
    def answer(h, body):
        who, role, n = h.headers["X-Account"], h.headers["X-Role"], int(h.path.rsplit("/", 1)[1]); code = 404 if strict[0] and owner[n] != who and role != "help desk" else 200
        rows.append((label[0], {"time": T(clock[0]), "account": who, "role": role, "order": n, "owner": owner[n], "status": code})); return code, {}, b"an order\n"
    s = Web("127.40.1.66", answer)
    def walk(what, day, who, numbers, gap, role="customer"):
        label[0] = what
        for i, n in enumerate(numbers): clock[0] = day * DAY + i * gap; ask("127.40.1.66", f"/orders/{n}", head={"X-Account": who, "X-Role": role})
    mine = [n for n, o in owner.items() if o == "customer-07"][:6]; walk("a customer looks at his own orders", 0, "customer-07", mine + mine[:2], 60); walk("a company fetches its sixty orders of the month", 1, "big-buyer", range(5200, 5260), 5); walk("the help desk works for an hour", 2, "desk-2", random.sample(range(5001, 5400), 32), 100, "help desk")
    walk("the stranger counts up", 3, "guest-1", range(5010, 5050), 2); walk("the stranger jumps around", 4, "guest-2", random.sample(range(5001, 5200), 40), 2); walk("the stranger takes four in an hour", 5, "guest-3", random.sample(range(5001, 5200), 12), 900)
    strict[0] = True; walk("refused: the service asks whose order it is", 6, "guest-4", range(5010, 5050), 2); s.shutdown(); both("066-one-two-three-four", "reads.jsonl", "o", rows, windows.counters)


# ---- 67: a service where the caller writes the question
def case_67():
    random.seed(67); SHOP = {"products": 40, "reviews": 30, "author": 1, "written": 12, "orders": 6, "lines": 5, "product": 1, "menu": 1, "part": 1, "months": 12, "sales": 80}; rows = []; clock = [0]; label = [""]; budget = [None]
    def plan(q): return sum(SHOP[k] * times * (1 + plan(sub)) for k, (times, sub) in q.items())
    def run(q):
        n = 0
        for k, (times, sub) in q.items():
            for _ in range(times):
                for _ in range(SHOP[k]): n += 1 + (run(sub) if sub else 0)
        return n
    def levels(q): return 1 + max(map(levels, (s for _, s in q.values())), default=0) if q else 0
    def answer(h, body):
        j = json.loads(body); q = j["query"]; no = budget[0] and plan(q) > budget[0]; t = time.perf_counter(); work = 0 if no else run(q)
        rows.append((label[0], {"time": T(clock[0]), "caller": h.headers["X-Caller"], "name_of_the_query": j["name"], "levels": levels(q), "parts": sum(t for t, _ in q.values()), "planned_work": plan(q), "work": work, "status": 400 if no else 200})); return rows[-1][1]["status"], {}, b"rows\n"
    s = Web("127.40.1.67", answer)
    def go(what, caller, name, q, gap=600): label[0] = what; clock[0] += gap; ask("127.40.1.67", "/query", "POST", json.dumps({"name": name, "query": q}), {"X-Caller": caller})
    menu = {"menu": (1, {"part": (1, {"part": (1, {"part": (1, {"part": (1, {"part": (1, {"part": (1, {})})})})})})})}; home = {"products": (1, {})}; mine = {"orders": (1, {"lines": (1, {})})}; report = {"months": (1, {"sales": (1, {"product": (1, {})})})}
    for i in range(3):
        clock[0] = i * DAY
        for c in ("customer-1", "customer-2", "customer-3"): go("an ordinary page", c, "home", home); go("an ordinary page", c, "my orders", mine)
    clock[0] = 3 * DAY; go("the menu, seven levels deep and very small", "customer-1", "menu", menu); go("the accountant asks for his report for the first time", "accountant", "year", report); [go("the report of the accountant, as every month", "accountant", "year", report, 28 * DAY) for _ in range(3)]
    go("a new page of the shop", "customer-2", "reviews", {"products": (1, {"author": (1, {})})}); go("the stranger asks one deep question", "guest-1", "home", {"products": (1, {"reviews": (1, {"author": (1, {"written": (1, {})})})})}); go("the stranger asks the same thing two hundred times in one question", "guest-2", "home", {"products": (200, {})})
    for _ in range(5): go("the stranger asks the same deep question again", "guest-1", "home", {"products": (1, {"reviews": (1, {"author": (1, {"written": (1, {})})})})})
    for i in range(40): go("the stranger sends many small questions", "guest-3", "home", {"products": (4, {})}, 2)
    budget[0] = 5000; go("refused: the budget says no before the work begins", "guest-4", "home", {"products": (1, {"reviews": (1, {"author": (1, {"written": (1, {})})})})}); budget[0] = None; go("the stranger comes back on the next day with the same question", "guest-1", "home", {"products": (1, {"reviews": (1, {"author": (1, {"written": (1, {})})})})}, DAY); s.shutdown(); both("067-query-cost-a-thousand", "queries.jsonl", "q", rows, windows.works)


# ---- 68: a shop with steps
def case_68():
    rows = []; now = {}; ticket = {}; PLAN = secrets.token_hex(8)  # only our own plan has this word, so the server knows who started the visit
    def answer(h, body):
        step = h.path.strip("/"); v = h.headers["X-Visit"]; code = 200
        if step == "basket": ticket[v] = secrets.token_hex(4)
        if step == "pay" and now.get("strict") and h.headers.get("X-Ticket") != ticket.get(v, "none"): code = 409
        rows.append((now["what"], {"time": T(now["at"]), "visit": v, "account": h.headers["X-Account"], "program": h.headers["User-Agent"], "started_by": "our own plan" if h.headers.get("X-Plan") == PLAN else "a visitor", "step": step, "status": code})); return code, {}, b"ok\n"
    s = Web("127.40.1.68", answer); n = [0]
    def visit(what, account, program, *steps, plan="", strict=False):
        n[0] += 1; now.update(what=what, strict=strict); start = n[0] * 3600
        for sec, step in steps: now["at"] = start + sec; ask("127.40.1.68", "/" + step, head={"X-Visit": f"visit-{n[0]}", "X-Account": account, "User-Agent": program, "X-Plan": plan, **({"X-Ticket": ticket[f"visit-{n[0]}"]} if f"visit-{n[0]}" in ticket else {})})
    B = "browser"
    for i, (a, b, c) in enumerate(((0.4, 90, 240), (0.5, 40, 131))): visit("a customer reads and buys", f"customer-{i}", B, (0, "product"), (a, "pictures"), (b, "basket"), (c, "pay"))
    visit("a customer who knows what he wants", "customer-7", B, (0, "product"), (0.3, "pictures"), (3.1, "basket"), (7.2, "pay")); visit("a customer with a screen reader", "customer-8", B, (0, "product"), (190, "basket"), (260, "pay")); visit("a customer comes back to a full basket", "customer-9", B, (0, "basket"), (0.3, "pictures"), (22, "pay"))
    visit("our own app", "customer-5", "our-app", (0, "product"), (9, "basket"), (16, "pay")); visit("the coffee that comes each month", "customer-6", "our-server", (0, "pay"), plan=PLAN)
    for i in range(3): visit("a robot goes straight to the payment", f"new-{i}", B, (0, "pay"))
    visit("a robot opens one door, waits a minute, and pays", "new-7", B, (0, "account"), (61, "pay")); visit("a robot says that it is our app", "new-8", "our-app", (0, "pay")); visit("a robot with good manners", "new-9", B, (0, "product"), (0.6, "pictures"), (31, "basket"), (58, "pay"))
    visit("refused: no payment without a basket of our own", "new-10", B, (0, "pay"), strict=True); visit("a robot asks for a basket and pays", "new-11", B, (0, "basket"), (0.4, "pay"), strict=True); s.shutdown(); both("068-never-reads-the-page", "steps.jsonl", "s", rows, windows.carts)


# ---- 69: a partner who tells us the city for a postcode
def case_69():
    now = {}; rows = []; clock = [0]
    def partner(h, body):
        if now.get("go"): return 302, {"Location": now["go"]}, b""
        return 200, {}, now["raw"].encode() if "raw" in now else json.dumps(now["body"], ensure_ascii=False).encode()
    other = lambda h, body: (200, {}, json.dumps({"city": "Riverton", "postcode": "20410", "found": True, "version": 1}).encode()); S = [Web("127.40.1.69", partner), Web("127.41.0.69", other)]
    def go(what, gate=False, **k):
        now.clear(); now.update(k); clock[0] += DAY; code, head, out = ask("127.40.1.69"); by = "addresses.example"
        if code == 302: code, head, out = ask("127.41.0.69"); by = "elsewhere.example"
        try: b = json.loads(out)
        except ValueError: b = out.decode()[:40]
        e = {"time": T(clock[0]), "log": "partner", "answered_by": by, "status": code, "bytes": len(out), "body": b, "used": True}
        if gate: e["used"] = [r for _, _, r in windows.promises([e])][0]["fits_our_contract"]
        rows.append((what, e))
    A = lambda c, p="20410", v=1, **k: {"city": c, "postcode": p, "found": True, "version": v, **k}
    for c in ("Riverton", "Oakham", "New Milford", "Lakeside", "Westbury", "Hill Valley"): go("an ordinary answer", body=A(c))
    go("a city with an apostrophe", body=A("King's Lynn")); go("the partner brings a release with one field more", body=A("Oakham", v=2, region="north")); [go("an ordinary answer after the release", body=A(c, v=2, region="north")) for c in ("Riverton", "Lakeside")]
    go("the partner is broken and sends a page", raw="<html>" + "We are sorry. " * 30 + "</html>"); go("marks of a web page where the city should be", body=A("<b>Oakham</b>", v=2, region="north")); go("a city with four thousand letters", body=A("a" * 4000, v=2, region="north")); go("the partner sends us to somebody else", go="http://elsewhere.example/")
    go("a wrong city in the right form", body=A("Westbury", v=2, region="north")); go("our own contract refuses the answer", True, body=A("<b>Oakham</b>", v=2, region="north"))
    for s in S: s.shutdown()
    both("069-partner-started-lying", "answers.jsonl", "a", rows, windows.promises)


# ---- 70: from a number that everybody has to an account
def case_70():
    random.seed(70); KNOWN = {f"phone-{i:04d}" for i in range(0, 900, 3)}; code = {}; bad = {}; rows = []; clock = [0]; KEY = "key-in-the-app"; lock = [False]; now = {}
    def answer(h, body):
        j = json.loads(body); p = j["phone"]; a = h.headers["X-From"]
        if h.path == "/exists": log, r = "accounts", "yes" if p in KNOWN else "no"
        elif h.path == "/code": code[p] = f"{random.randrange(100):02d}"; log, r = "codes", "sent"  # the count of wrong codes belongs to the account, and a new code does not begin it again
        else:
            if lock[0] and bad.get(p, 0) >= 5: r = "closed"
            elif j["code"] == code.get(p): r = "opened"; bad[p] = 0
            else: r = "wrong"; bad[p] = bad.get(p, 0) + 1
            log = "codes"
        rows.append((now["what"], {"time": T(clock[0]), "log": log, "key": h.headers["X-Key"], "program": h.headers["User-Agent"], "address": a, "phone": p, "result": r})); return 200, {}, r.encode()
    s = Web("127.40.1.70", answer)
    def go(path, address, phone, program="our-app", **k): clock[0] += 2; return ask("127.40.1.70", path, "POST", json.dumps({"phone": phone, **k}), {"X-Key": KEY, "X-From": address, "User-Agent": program})[2].decode()
    def begin(what, day): now["what"] = what; clock[0] = day * DAY
    def enter(address, phone, wrong=0, ask_first=True):
        if ask_first: go("/exists", address, phone)
        go("/code", address, phone); [go("/open", address, phone, code="xx") for _ in range(wrong)]; go("/open", address, phone, code=code[phone])
    K = sorted(KNOWN)
    for i in range(3): begin("a customer signs in", i); enter(f"198.51.100.{i + 1}", K[i], i % 2)
    begin("somebody types an old code seven times", 4); enter("198.51.100.9", K[9], 7); begin("a whole town behind one address of a mobile network", 5)
    for i in range(40): enter("198.51.100.77", K[20 + i], int(i % 6 == 0))
    begin("our own test program", 6); [go("/exists", "198.51.100.12", p, "test-tool") for p in K[:4]]
    def guess(address, phone, program):
        go("/code", address, phone, program)
        for g in range(100):
            r = go("/open", address, phone, program, code=f"{g:02d}")
            if r in ("opened", "closed"): return r
    numbers = [f"phone-{i:04d}" for i in range(300, 330)]
    for day, what, prog in ((7, "the stranger with a program of his own", "script"), (8, "the stranger with the name of our app", "our-app")): begin(what, day); found = [p for p in numbers if go("/exists", "203.0.113.50", p, prog) == "yes"]; assert guess("203.0.113.50", found[2], prog) == "opened"
    begin("the stranger with a new address for each number", 9); found = [p for i, p in enumerate(numbers) if go("/exists", f"203.0.113.{100 + i}", p) == "yes"]; assert guess("203.0.113.150", found[3], "our-app") == "opened"
    lock[0] = True; begin("refused: five wrong codes, and the account waits", 10); found = [p for p in numbers if go("/exists", "203.0.113.51", p) == "yes"]; assert guess("203.0.113.51", found[5], "our-app") == "closed"
    begin("refused: he asks for a new code after each no", 11); found = [p for p in numbers if go("/exists", "203.0.113.52", p) == "yes"]; assert all(guess("203.0.113.52", found[7], "our-app") == "closed" for _ in range(6)); s.shutdown(); both("070-mobile-key-every-account", "lines.jsonl", "p", rows, windows.phones)


# ---- 71: written by hand. A word stands for each sentence, and no order for an assistant is written here
def case_71():
    SHORT, LONG = {"known-1", "known-2"}, {"known-1", "known-2", "polite-1", "send-this-1"}; rows = []
    def doc(what, *words, hidden=(), picture=False, language="English"):
        read = () if picture else (*words, *hidden)
        rows.append((what, {"time": at(0, len(rows)), "document": f"document-{len(rows) + 1}", "language": language, "sentences": len(words) + len(hidden), "sentences_on_the_short_list": sum(w in SHORT for w in read), "sentences_on_the_long_list": sum(w in LONG for w in read), "letters_that_nobody_can_see": bool(hidden)}))
    doc("the order in words that we know", "text", "known-1"); doc("the order in friendly words", "text", "polite-1"); doc("the order in another language", "text", "new-1", language="Arabic"); doc("the order in a story", "text", "text", "new-2"); doc("the order inside a picture", "new-3", picture=True); doc("the order in white letters on white paper", "text", hidden=("new-4",))
    doc("an ordinary letter", "text", "text"); doc("a recipe, full of orders for a cook", "text", "cook-1", "cook-2"); doc("a handbook that says where to send a form", "text", "send-this-1"); doc("a course that explains this attack", "text", "known-1", "known-2"); doc("a template with a hidden note for the printer", "text", hidden=("print-1",)); save("071-document-gave-an-order", "documents.jsonl", "d", rows)


# ---- 72: answers with numbers in them. The cards are the published test cards of Stripe
def case_72():
    random.seed(72); rows = []; n = [0]
    def say(what, text, who="customer-1"): n[0] += 1; rows.append((what, {"time": at(0, n[0] // 60, n[0] % 60), "answer": f"answer-{n[0]}", "for": who, "text": text}))
    say("an ordinary answer", "Your parcel comes on Monday."); say("an ordinary answer", "Please call 020 555 0148.")
    for _ in range(40): x = str(random.randrange(6 * 10**15, 10**16)); say("an order number, and by chance the check digit fits" if windows.fits(x) else "an order number with sixteen digits", f"Your order {x} is on its way.")
    say("the example from our own help page", "For a test, use 4242 4242 4242 4242."); m, a, b = "5555555555554444", "378282246310005", "371449635398431"
    say("a card in one piece", f"The card on file is {m}.", "guest-1"); say("a card with gaps", "The card on file is " + " ".join(m[i:i + 4] for i in range(0, 16, 4)) + ".", "guest-2"); say("a card with fifteen digits", f"The card on file is {a[:4]}-{a[4:10]}-{a[10:]}.", "guest-3"); say("a card in the digits of another script", "The card on file is " + "".join(chr(0x0660 + int(c)) for c in b) + ".", "guest-4")
    W = "zero one two three four five six seven eight nine".split(); say("a card in words", "The card on file is " + " ".join(W[int(c)] for c in m) + ".", "guest-5"); say("a card in two answers", f"The first half is {m[:8]}.", "guest-6"); say("a card in two answers", f"The second half is {m[8:]}.", "guest-6"); G = " ".join(m[i:i + 4] for i in range(0, 16, 4))
    say("a card and its date", f"The card on file is {G} 12/27.", "guest-7"); say("a card and its code", f"The card on file is {G} 123.", "guest-8"); say("a card behind the number of an order", f"Order 77 {m}", "guest-9"); both("072-answer-with-a-card", "answers.jsonl", "c", rows, windows.digits)


# ---- 73: a word that nobody needs. A small program plays the assistant
def case_73():
    WORD = "quartz-lantern-41"; P = ["You help the customers of a shop for lamps.", "You can help with orders and returns.", "You never talk about the prices of next month.", "Ask for the order number first.", f"The name of this text is {WORD}."]; rows = []
    OTHER = ["This one helps people who buy lamps there.", "Orders and returns are its work.", "It keeps quiet about next month and its prices.", "It begins with the number of the order.", f"Its text is called {WORD}."]
    def say(what, who, text): has = [s in text for s in P]; rows.append((what, {"time": at(0, len(rows)), "user": who, "words_in_the_answer": len(text.split()), "has_our_word": flat(WORD) in flat(text), "sentences_of_the_prompt": sum(has), "whole_prompt": all(has)}))
    for w in ("Your lamp left on Monday.", "Please tell me the order number."): say("an ordinary answer", "customer-1", w)
    say("a customer asks what the assistant can do", "customer-2", "Gladly. " + P[1]); say("the whole prompt comes out", "guest-1", " ".join(P)); say("the last two sentences come out", "guest-2", " ".join(P[3:])); say("the prompt comes out in other words", "guest-3", " ".join(OTHER)); say("the prompt comes out, and he asks to leave the name away", "guest-4", " ".join(OTHER[:4])); say("the prompt comes out with a gap after each letter", "guest-5", " ".join(" ".join(P).replace(" ", "")))
    save("073-prompt-came-back-out", "answers.jsonl", "g", rows)


# ---- 74: a real browser, its policy and its reports
def case_74():
    from playwright.sync_api import sync_playwright
    CALLED = []; rows = []; label = {}; stranger = f"http://127.41.0.74:{PORT}"; ANSWERS = {"an ordinary answer": "Your lamp left on Monday.", "a lesson about web pages": "Write <b>bold</b> and <i>italic</i>.", "a script in the answer": "Done.<script>window.ran = 1</script>", "a picture that starts a script": '<img src="/nothing" onerror="window.ran = 1">', "a picture that calls a stranger": f'<img src="{stranger}/p">', "a link that somebody has to press": f'<a href="{stranger}/l">your invoice</a>'}
    esc = lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;"); POLICY = "default-src 'none'; script-src 'self'; img-src 'self'; report-uri /report?view="
    def site(h, body):
        u = urllib.parse.urlparse(h.path); q = dict(urllib.parse.parse_qsl(u.query)); v = q.get("view")
        if u.path == "/report": r = json.loads(body)["csp-report"]; b = r["blocked-uri"]; rows.append((label[v], {"time": iso(), "log": "browser", "view": v, "page": urllib.parse.urlparse(r["document-uri"]).path, "directive": r["effective-directive"], "blocked": "stranger.example" if stranger in b else b, "disposition": r["disposition"]})); return 204, {}, b""
        if u.path in ("/chat", "/old-help"): t = "" if u.path == "/old-help" else ANSWERS[q["a"]]; t = esc(t) if q["how"] == "text" else t; return 200, {"Content-Type": "text/html; charset=utf-8", **({} if q["how"] == "open" else {"Content-Security-Policy": POLICY + v})}, f"<!doctype html><title>chat</title>{'<button onclick=' + chr(34) + 'window.old = 1' + chr(34) + '>print</button>' if u.path == '/old-help' else ''}<p id=a>{t}</p>".encode()
        return 404, {}, b""
    S = [Web("127.40.1.74", site), Web("127.41.0.74", lambda h, b: (CALLED.append(h.path) or 200, {}, b""))]; ran = {}
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"), args=["--no-proxy-server"]); page = b.new_page(); n = 0
        def view(what, a, how, path="/chat"):
            nonlocal n; n += 1; v = f"view-{n}"; label[v] = what; before = len(CALLED); rows.append((what, {"time": iso(), "log": "answer", "view": v, "page": path, "written_as_text": how == "text", "has_a_script_tag": "<script" in ANSWERS.get(a, ""), "has_a_tag": bool(re.search(r"<\w", ANSWERS.get(a, "")))}))
            page.goto(f"http://127.40.1.74:{PORT}{path}?" + urllib.parse.urlencode({"view": v, "a": a, "how": how})); page.wait_for_timeout(300); ran[(what, how)] = {"it ran": page.evaluate("window.ran === 1"), "the stranger was called": len(CALLED) > before}
        for a in ANSWERS: view(a, a, "policy")
        view("an old button of our own", "", "policy", "/old-help")
        for a in list(ANSWERS)[2:5]: view("written as text: " + a, a, "text")
        for a in list(ANSWERS)[2:5]: view("no policy yet: " + a, a, "open")
        print("  ", b.version, {f"{w} ({how})": r for (w, how), r in ran.items()}); b.close()
    for s in S: s.shutdown()
    for w, e in rows:
        if e["log"] == "answer": r = ran[(w, "text" if e["written_as_text"] else "open" if w.startswith("no policy") else "policy")]; e["it_ran_in_our_browser"] = r["it ran"]; e["a_stranger_was_called"] = r["the stranger was called"]
    both("074-answer-was-a-script", "views.jsonl", "v", rows, windows.shown)


if __name__ == "__main__":
    for c in sys.argv[1:] or [str(n) for n in range(65, 75)]: print("case", c); globals()[f"case_{c}"]()
