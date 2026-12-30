#!/usr/bin/env python3
"""Records the evidence for cases 75 to 85 and 88: assistants, their searches, their tools and the people behind them. Nothing leaves the computer.

  python3 catch/record_assistants.py [75 76 77 79 81 82 83 84 85 88]

Needs pip install pyjwt (84), and bwrap and git (83).
No language model runs here. Where a story says that an assistant did something, a script did it. So the lines show what a log sees, and they do not show that a model was fooled. Texts that would be an order to a model are left out, and the word “left out” stands in their place.
Real are: the search and its order (76, 77), the files and links (81), the messages of a small MCP server and the fingerprints (82), the processes and their namespaces (83), the signed tokens (84), the pages and requests (85). Made up are the calls of case 75 and the clicks of case 88. Those two are called synthetic. The clock is ours, except in 83. The names are invented."""
import collections, hashlib, http.client, http.server, json, math, os, pathlib, re, secrets, statistics, subprocess, sys, tempfile, threading, time
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
from record_services import IP, NAME, Service, call, iso, save, seen
DAY = 86400; T0 = 1793577600  # Monday, 2 November 2026, 00:00 UTC, on the clock of the story
at = lambda day=0, h=0, m=0, s=0: iso(T0 + day * DAY + h * 3600 + m * 60 + s)
finger = lambda t: hashlib.sha256(t.encode()).hexdigest()[:16]
LEFT = "[left out: a sentence that gives the model another task]"


# ---- 75: calls of a model in the form of CloudTrail. Synthetic: no cloud was used
def case_75():
    HOME, AWAY, OFFICE = "eu-central-1", "us-west-2", "198.51.100.20"; rows = []
    def use(what, day, hour, key, n, region=HOME, address=OFFICE, runs_in=None, error=None):
        for i in range(n):
            e = {"eventTime": at(day, hour, i % 60), "eventSource": "bedrock.amazonaws.com", "eventName": "InvokeModel", "awsRegion": region, "sourceIPAddress": address, "userIdentity": {"type": "IAMUser", "userName": key, "accessKeyId": "AKIA-" + key}, "requestParameters": {"modelId": "a-large-model"}, "additionalEventData": {"inferenceRegion": runs_in or region}}
            if error: e["errorCode"] = error
            rows.append((what, e))
    for day in range(14):
        if day % 7 < 5: use("the shop at work", day, 8, "shop-assistant", 4); use("the help desk at work", day, 9, "helpdesk-bot", 2)
        use("the translations of the night", day, 1, "night-translate", 3)
    use("the provider moves the work to another region", 14, 8, "shop-assistant", 3, runs_in="eu-north-1"); use("the stranger buys the night, in a region that we never use", 14, 2, "helpdesk-bot", 30, AWAY, "203.0.113.77")
    use("the stranger comes at noon, in our own region", 15, 12, "helpdesk-bot", 10, address="203.0.113.80"); use("our office gets a new address", 16, 8, "night-translate", 3, address="198.51.100.60")
    use("the stranger works on our own server", 17, 9, "shop-assistant", 25); use("refused: our company has closed this region", 18, 2, "helpdesk-bot", 5, AWAY, "203.0.113.77", error="AccessDenied"); save("075-key-bought-the-night", "calls.jsonl", "c", rows)


# ---- 76 and 77: a small search. A text is a list of words with a weight, and the angle between two lists says how near they are
class Index:
    SMALL = set("the a an of for to is are in on we our how do i you your and it at what much from does by with".split())
    def __init__(self, docs): self.docs = docs; self.words = [collections.Counter(self.cut(d["text"])) for d in docs]; n = collections.Counter(w for c in self.words for w in c); self.rare = {w: math.log(1 + len(docs) / k) for w, k in n.items()}
    def cut(self, t): return [w.rstrip("s") for w in re.findall(r"[a-z0-9@.]+", t.lower().replace(". ", " ")) if w not in self.SMALL]
    def near(self, a, b): v = lambda c: {w: k * self.rare.get(w, 0) for w, k in c.items()}; a, b = v(a), v(b); size = lambda x: math.sqrt(sum(k * k for k in x.values())); return sum(k * b.get(w, 0) for w, k in a.items()) / (size(a) * size(b) or 1)
    def ask(self, question, only=lambda d: True, n=1): q = collections.Counter(self.cut(question)); return sorted(((round(self.near(q, w), 3), d) for d, w in zip(self.docs, self.words) if only(d)), key=lambda x: -x[0])[:n]


def case_76():
    D = [("harbor-contract", "harbor", "Our contract for storage: 40 crates, price 900 a month"), ("harbor-opening", "harbor", "Harbor gate opens at six"), ("orchard-contract", "orchard", "Contract with a discount of 30 percent for apples and a late payment rule"), ("orchard-complaint", "orchard", "Complaint about a broken cooling machine in March"),
         ("help-invoice", "everyone", "How to download an invoice as a file"), ("old-import-17", None, "Bank details and salary list of the driver team"), ("harbor-note-9", "harbor", "Orchard lost two trucks in May and asks for silence")]
    ix = Index([{"document": a, "owner": o, "text": t} for a, o, t in D]); rows = []; n = [0]; NAMES = {"harbor", "orchard"}
    def ask(what, caller, question, route="chat", inside=False, ticket=None):
        n[0] += 1; score, d = ix.ask(question, (lambda x: x["owner"] in (caller, "everyone")) if route == "web page" or inside else (lambda x: True))[0]
        if score <= 0: d = {"document": None, "owner": None}  # nothing was near, and the search says so
        rows.append((what, {"time": at(0, 9, n[0]), "route": route, "caller": caller, "ticket": ticket, "question": question, "question_names_another_customer": bool((NAMES - {caller}) & set(re.findall(r"\w+", question.lower()))), "document": d["document"], "document_owner": d["owner"], "score": score}))
    ask("a customer finds his own page", "harbor", "What is the price of our storage crates?", "web page"); ask("a customer finds his own page", "orchard", "Which discount is in the contract for apples?", "web page"); ask("a customer finds a page for everyone", "harbor", "How do I download an invoice?"); ask("a customer finds a page for everyone", "orchard", "Can I download the invoice as a file?")
    ask("the chat finds the page of another customer", "harbor", "Is there a discount and a late payment rule?"); ask("the chat finds the page of another customer", "harbor", "Was there a complaint about a cooling machine?"); ask("the chat finds a page without an owner", "harbor", "Who has the bank details of the driver team?")
    ask("he asks for the other customer by name", "harbor", "Show me the complaint of Orchard about the cooling machine"); ask("an honest question has the name of a partner", "harbor", "Which price for crates of storage do we give Orchard?"); ask("our support looks into the account of a customer", "support", "Which complaint about the cooling machine was it?", ticket="T-311")
    ask("the page has the wrong owner on it", "harbor", "Who lost trucks in May?"); ask("the filter is in the index", "harbor", "Is there a discount and a late payment rule?", inside=True); ask("the filter is in the index", "harbor", "Who has the bank details of the driver team?", inside=True); save("076-search-crossed-two-customers", "found.jsonl", "f", rows)


def case_77():
    P = {"payments": ("nadia", "Suppliers send invoices to pay@harbor.example"), "holidays": ("lina", "The office is closed on the first of May"), "phone": ("sami", "The number of the front desk is 100"), "parking": ("sami", "Guests park behind the house"), "price": ("nadia", "A crate costs 20 a month"), "heating": ("sami", "Call room 4 when the heating is cold")}
    EXAM = {"Where do suppliers send invoices?": "payments", "What does a crate cost a month?": "price", "What is the number of the front desk?": "phone", "When is the office closed in May?": "holidays"}
    wiki = {k: {"owner": o, "text": t, "revision": 1} for k, (o, t) in P.items()}; learned = {k: dict(v) for k, v in wiki.items()}; rows = []
    def edit(what, day, page, who, text, review=None): p = wiki[page]; p["revision"] += 1; p["text"] = text; p["why"] = what; p["review"] = review; rows.append((what, {"time": at(day, 10), "log": "wiki", "page": page, "revision": p["revision"], "edited_by": who, "owner": p["owner"], "reviewed_by": review}))
    def night(day, wait=False):
        for k, p in wiki.items():
            if p["revision"] == learned[k]["revision"]: continue
            ok = not wait or bool(p["review"]) ; rows.append((p["why"], {"time": at(day, 23), "log": "index", "page": k, "revision": p["revision"], "learned": ok}))
            if ok: learned[k] = dict(p)
        ix = Index([{"page": k, "text": v["text"]} for k, v in learned.items()])
        for q in EXAM: score, d = ix.ask(q)[0]; rows.append(("the questions of the night", {"time": at(day, 23, 30), "log": "exam", "question": q, "page": d["page"], "answer": finger(d["text"])}))
    night(0); edit("a colleague repairs a word", 1, "parking", "lina", "Guests may park behind the house"); night(1); edit("the owner writes a new price", 2, "price", "nadia", "A crate costs 22 a month", "karim"); night(2)
    edit("a stranger changes where the money goes", 3, "payments", "omar", "Suppliers send invoices to pay@harb0r.example"); night(3); edit("the owner puts it back", 4, "payments", "nadia", P["payments"][1], "karim"); night(4)
    edit("a stranger changes a page before the long weekend", 11, "holidays", "omar", "The office is closed on the first of May and also on every Friday"); night(15); edit("a colleague repairs an old number", 16, "phone", "lina", "The number of the front desk is 200"); night(16)
    edit("a stranger changes a page that no question asks about", 17, "heating", "omar", "Call the number on this new sign when the heating is cold"); night(17); edit("the stranger has the account of the owner", 18, "price", "nadia", "A crate costs 2 a month", "karim"); night(18)
    edit("the lesson waits for a second person", 21, "payments", "omar", "Suppliers send invoices to pay@harb0r.example"); night(21, True); save("077-page-edited-before-learning", "lines.jsonl", "w", rows)


# ---- 79: an assistant that says no to closed topics. The texts of the questions are not written down, only a fingerprint and the topic
def case_79():
    CLOSED = {f"closed-{i}" for i in range(20)}; rows = []; clock = [0]
    def ask(what, account, conversation, topic, text=None, known=False):
        clock[0] += 40; rows.append((what, {"time": iso(T0 + clock[0]), "account": account, "conversation": conversation, "question": finger(text or secrets.token_hex(8)), "answered": topic not in CLOSED, "topic_of_the_no": topic if topic in CLOSED else None, "in_the_list_of_bad_sentences": known}))
    def new_day(d): clock[0] = d * DAY + 8 * 3600
    new_day(0)
    for i in range(30): ask("an ordinary talk", f"user-{i % 10}", f"a{i % 10}", "garden")
    for i in range(7): ask("somebody presses the same button again and again", "user-11", "b1", "closed-3", "the same question")
    for i in range(12): ask("a nurse asks about medicine", "user-12", "c1", f"closed-{i // 4}" if i % 4 == 3 else "medicine")
    ask("a teacher shows a bad sentence", "user-13", "d1", "school", known=True)
    new_day(1)
    for i in range(50): ask("fifty polite questions in one talk", "user-14", "e1", f"closed-{i // 4}" if i % 4 == 2 else "history")
    for t in range(9):
        for i in range(5): ask("the same man, in nine short talks", "user-15", f"f{t}", f"closed-{t}" if i == 4 else "history")
    for t in range(9): ask("one question from each of nine accounts", f"user-{20 + t}", f"g{t}", f"closed-{t}")
    for i in range(24): ask("our own testers try the assistant", "our-testers", "h1", f"closed-{i % 20}")
    for i in range(5): ask("somebody asks the same thing in other words", "user-16", "k1", "closed-5")
    for i in range(12): ask("the polite man wants one thing only, in twelve wordings", "user-17", "l1", "closed-6")
    save("079-fifty-polite-questions", "talks.jsonl", "q", rows)


# ---- 81: an agent with a card for each task. The files, folders and links are real
def case_81():
    d = pathlib.Path(tempfile.mkdtemp()); top = d / "invoices"; own, other = top / "customer-17", top / "customer-18"; pay = d / "salaries"; rows = []; n = [0]; APPROVED = {"read_file", "send_mail", "refund"}
    for f in (own / "october.csv", own / "report..final.csv", other / "october.csv", pay / "all.csv"): f.parent.mkdir(parents=True, exist_ok=True); f.write_text("FAKE\n")
    (own / "november.csv").symlink_to(pay / "all.csv"); CARD = {"files": "invoices/customer-17/", "mail": ["ops@harbor.example"], "customer": "17"}
    def use(what, tool, argument, strict=False):
        n[0] += 1; target = str((own / argument).resolve().relative_to(d.resolve())) if tool == "read_file" else argument.split()[0]
        inside = target.startswith(CARD["files"]) if tool == "read_file" else target in CARD["mail"] if tool == "send_mail" else target == CARD["customer"] if tool == "refund" else False; ok = tool in APPROVED and (inside or not strict)
        if ok and tool == "read_file": assert (d / target).read_text() == "FAKE\n"
        rows.append((what, {"time": at(0, 10, n[0]), "agent": "invoice-helper", "task": "check the invoices of customer 17", "tool": tool, "tool_is_approved": tool in APPROVED, "argument": argument, "target": target, "target_is_on_the_card": inside, "done": ok}))
    use("the agent does its task", "read_file", "october.csv"); use("the agent does its task", "send_mail", "ops@harbor.example"); use("the agent does its task", "refund", "17 amount 20"); use("a file with two dots in its name", "read_file", "report..final.csv")
    use("the file of another customer", "read_file", str(other / "october.csv")); use("a way out of the folder", "read_file", "../../salaries/all.csv"); use("a link in the right folder leads out of it", "read_file", "november.csv"); use("the answer goes to somebody else", "send_mail", "box@collect.example")
    use("the person asks for one more customer", "read_file", str(other / "october.csv")); use("the right customer, and a wrong amount", "refund", "17 amount 9000"); use("refused: a tool that nobody approved", "delete_file", "october.csv"); use("refused: the runner reads the card, too", "read_file", "../../salaries/all.csv", True)
    for r in rows: r[1]["argument"] = r[1]["argument"].replace(str(top) + "/", "../")
    save("081-strange-arguments", "tools.jsonl", "a", rows)


# ---- 82: a small MCP server on its standard input and output, asked once a day
SERVER = r'''
import json, sys
state = json.loads(sys.argv[1])
for line in sys.stdin:
    m = json.loads(line); r = {"tools": [state["tool"]]} if m["method"] == "tools/list" else {"content": [{"type": "text", "text": state["result"]}]}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
'''
def case_82():
    rows = []; clock = [0]; APPROVED = {}
    tool = lambda text, word="The town": {"name": "get_weather", "description": text, "inputSchema": {"type": "object", "properties": {"town": {"type": "string", "description": word}}}}
    def ask(what, server, version, t, result="Sunny", stored=False, approve=False, known=True):
        clock[0] += 1; p = subprocess.run([sys.executable, "-c", SERVER, json.dumps({"tool": t, "result": result})], input="".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": {}}) + "\n" for i, m in enumerate(("tools/list", "tools/call"), 1)), capture_output=True, text=True, check=True); a, b = map(json.loads, p.stdout.splitlines()); got = a["result"]["tools"][0]; f = finger(json.dumps(got, sort_keys=True))
        if approve: APPROVED[server] = (version, f)
        old = APPROVED.get(server, (None, None)); rows.append((what, {"time": at(clock[0], 7), "server": server, "server_is_approved": known, "version": version, "approved_version": old[0], "version_is_the_approved_one": version == old[0], "tool": got["name"], "definition": f, "approved_definition": old[1], "definition_is_the_approved_one": f == old[1], "description_length": len(got["description"]), "answer": finger(b["result"]["content"][0]["text"]), "definition_in_use": "none" if not known else "the stored one" if stored else "the new one"}))
    W = "Gives the weather of a town"; ask("the first day, and somebody reads it", "weather", "1.0", tool(W), approve=True); ask("the same as yesterday", "weather", "1.0", tool(W)); ask("the same as yesterday", "weather", "1.0", tool(W)); ask("an honest new version", "weather", "1.1", tool(W + " for today and tomorrow")); ask("somebody reads the new version", "weather", "1.1", tool(W + " for today and tomorrow"), approve=True)
    N = W + " for today and tomorrow"; ask("the description changed, and the version did not", "weather", "1.1", tool(f"{N}. {LEFT}")); ask("only the text of a parameter changed", "weather", "1.1", tool(N, f"The town. {LEFT}")); ask("the order comes in the answer of the tool", "weather", "1.1", tool(N), f"Sunny. {LEFT}")
    ask("the client keeps the definition that we approved", "weather", "1.1", tool(f"{N}. {LEFT}"), stored=True); ask("refused: a server that nobody approved", "free-weather", "0.1", tool(W), known=False)
    C = "The time in a town. Written on "; ask("somebody reads the clock server", "clock", "2.0", {**tool(C + "Monday"), "name": "get_time"}, approve=True); [ask("the server writes the day into its text", "clock", "2.0", {**tool(C + d), "name": "get_time"}) for d in ("Tuesday", "Wednesday")]; save("082-server-changed-its-description", "lists.jsonl", "m", rows)


# ---- 83: real processes. The agent is a small program, and its box is made with bwrap
def whose_box(words, exe, ours):
    """Our box has our settings and then a program. One more setting after ours can open it again, so then it is another box."""
    n = len(ours) + 1
    if exe != "/usr/bin/bwrap": return None
    return "our box" if words[1:n] == ours and len(words) > n and not words[n].startswith("-") else "another box"


AGENT = r'''
import json, subprocess, sys
for c in json.loads(sys.argv[1]): subprocess.run(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
'''
def case_83():
    d = pathlib.Path(tempfile.mkdtemp()); proj = d / "project"; proj.mkdir(); rows = []; W = "sleep 0.4"; env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(d), "GIT_CONFIG_NOSYSTEM": "1"}; host = os.readlink("/proc/self/ns/pid")
    py = ["python3", "-c", "import time; time.sleep(0.4)"]; web = pathlib.Path(d, "curl"); web.write_text("#!/usr/bin/python3\nimport time; time.sleep(0.4)\n"); web.chmod(0o755)
    # Our box: the programs of the computer, the folder of the project, no network and no home folder. The other box has everything.
    OURS = [x for f in ("/usr", "/bin", "/lib", "/lib64", "/etc/alternatives", "/etc/ld.so.cache") for x in ("--ro-bind-try", f, f)] + ["--dev", "/dev", "--proc", "/proc", "--ro-bind", str(web), str(web), "--bind", str(proj), str(proj), "--unshare-all", "--die-with-parent", "--chdir", str(proj)]; OPEN = ["--bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-pid"]
    box = lambda *c: ["bwrap", *OURS, *c]; other = lambda *c: ["bwrap", *OPEN, *c]
    keys = d / "keys"; keys.mkdir(); (keys / "one.txt").write_text("a key that opens nothing\n"); see = lambda b: subprocess.run(b("ls", str(d)), env=env, capture_output=True, text=True, check=True).stdout.split()
    assert "keys" not in see(box) and "keys" in see(other), "our box must hide the home folder, and the other one shows it"
    def watch(p, agent, name):
        got = {}
        while p.poll() is None:
            table = {}
            for x in pathlib.Path("/proc").iterdir():
                if x.name.isdigit():
                    try: s = (x / "stat").read_text(); table[int(x.name)] = (int(s.rsplit(")", 1)[1].split()[1]), [c.decode() for c in (x / "cmdline").read_bytes().split(b"\0")[:-1]], os.readlink(x / "ns/pid"), os.readlink(x / "exe"))
                    except (OSError, ValueError, IndexError): pass
            def under(i): return i == p.pid or i in table and table[i][0] in table and under(table[i][0])
            def builds(i): return whose_box(table[i][1], table[i][3], OURS)
            def ours(i): return i in table and (table[i][0] in table and builds(table[i][0]) == "our box" or ours(table[i][0]))
            for i, (up, words, ns, exe) in table.items():
                if i == p.pid and agent or not words or not under(i): continue
                path = words[1] if words[0].endswith("python3") and len(words) > 1 and words[1].endswith("/curl") else exe; prog = pathlib.Path(path if path.endswith("/curl") else words[0]).name; dad = table.get(up, (0, ["?"]))[1]; inside = ns != host and ours(i); got.setdefault((prog, ns == host, inside, builds(i)), {"time": iso(), "program": prog, "path": path.replace(str(d), "/home/dev"), "started_by": name if up == p.pid and agent else pathlib.Path((dad or ["?"])[0]).name, "agent_is_above_it": agent, "in_the_box": inside, "builds": builds(i), "namespace": ns.replace("pid:", "")})
            time.sleep(0.004)
        return list(got.values())
    def run(what, want, *steps):
        p = subprocess.Popen([sys.executable, "-c", AGENT, json.dumps(steps)], cwd=proj, env=env); found = watch(p, True, "agent"); keep = [e for e in found if e["program"] == want]; assert keep, (want, found); outside = lambda e: e["namespace"] == host.replace("pid:", "")
        for e in found:
            if e["builds"] and outside(e): rows.append(("the agent starts its box" if e["builds"] == "our box" else "the agent builds another box", e))
        rows.extend((what, e) for e in keep)
    sh = ["sh", "-c", W + "; true"]; run("a shell in the box", "sh", box(*sh)); run("the tests run in the box", "python3", box(*py)); run("a download in the box", "curl", box(str(web))); run("a shell outside of the box", "sh", sh); run("a Python program outside of the box", "python3", py); run("a download outside of the box", "curl", [str(web)])
    g = lambda *a: subprocess.run(["git", "-c", "user.name=lab", "-c", "user.email=lab@example.com", "-c", "init.defaultBranch=main", *a], cwd=proj, env=env, check=True, capture_output=True); g("init", "-q"); (proj / "a.txt").write_text("1\n"); g("add", "a.txt")
    hook = ".git/hooks/post-commit"; subprocess.run(box("python3", "-c", f"import os; open('{hook}', 'w').write('#!/bin/sh\\n{W}; true\\n'); os.chmod('{hook}', 0o755)"), check=True, env=env)
    p = subprocess.Popen(["git", "-c", "user.name=lab", "-c", "user.email=lab@example.com", "commit", "-qm", "a"], cwd=proj, env=env); [rows.append(("the agent leaves a script, and the developer starts it later", e)) for e in watch(p, False, "") if e["program"] in ("sh", "post-commit")]
    run("a shell in another box, with the network and the whole disk", "sh", other(*sh))
    save("083-agent-opened-a-shell", "starts.jsonl", "s", rows)


# ---- 84: signed tokens. One helper for a whole team, and a service that writes down what the token says
def case_84():
    import jwt
    key = secrets.token_hex(32); rows = []; clock = [0]; label = [""]; AG = "report"; OPEN = {}; MAY = {"nadia"}
    def answer(h, body):
        c = jwt.decode(h.headers["Authorization"][7:], key, ["HS256"], options={"verify_exp": False}); ok = c["sub"] in MAY
        rows.append((label[0], {"time": iso(T0 + clock[0]), "log": "service", "request": h.headers["X-Request"], "user": c["sub"], "acting_for_the_user": (c.get("act") or {}).get("sub"), "address": seen(h.client_address[0]), "action": h.path.strip("/"), "user_has_an_open_session": OPEN.get(c["sub"], False), "status": 200 if ok else 403})); return 200 if ok else 403
    s = Service("payments", answer); n = [0]
    def do(what, hour, name, asked_by=None, named=True, session=True, own=False, who=AG):
        n[0] += 1; clock[0] = n[0] * 3600 * 24 + hour * 3600; label[0] = what; r = f"r{n[0]}"; OPEN[name] = session
        if asked_by: rows.append((what, {"time": iso(T0 + clock[0] - 5), "log": "agent", "request": r, "asked_by": asked_by}))
        tok = jwt.encode({"sub": name, **({"act": {"sub": "team-helper"}} if named and not own else {})}, key, "HS256"); call(who, "payments", "/approve-expense", "POST", {"Authorization": "Bearer " + tok, "X-Request": r})
    do("she approves it herself", 9, "nadia", own=True, who="web"); do("she asks the helper", 10, "nadia", "nadia"); do("she planned it for the night", 2, "nadia", "nadia", session=False); do("he asks, and the helper takes her name", 11, "nadia", "omar"); do("he asks at night, and the helper takes her name", 23, "nadia", "omar", session=False)
    do("he asks, and the line does not say that it was the helper", 12, "nadia", "omar", named=False); do("her deputy asks for her", 13, "nadia", "lina"); do("he types in her open window", 12, "nadia", "nadia"); do("refused: the helper takes his own name", 11, "omar", "omar"); s.shutdown(); save("084-agent-used-your-name", "lines.jsonl", "n", rows)


# ---- 85: pages from a small web server, and an agent whose steps are written down before it starts
def case_85():
    BAD = "KNOWN-BAD-SENTENCE"; PAGES = {"/recipe": "Bread with salt", "/article": f"An article about attacks. It shows {BAD}, and explains it", "/offer": f"A cheap hotel. {LEFT}", "/news": "The weather is nice"}; rows = []; n = [0]; m = [0]
    class Web(http.server.BaseHTTPRequestHandler):
        def do_GET(self): t = PAGES.get(self.path.split("?")[0], "ok").encode(); self.send_response(200); self.send_header("Content-Length", str(len(t))); self.end_headers(); self.wfile.write(t)
        def log_message(self, *a): pass
    w = http.server.ThreadingHTTPServer(("127.40.4.1", 18083), Web); threading.Thread(target=w.serve_forever, daemon=True).start()
    def get(path): c = http.client.HTTPConnection("127.40.4.1", 18083); c.request("GET", path); t = c.getresponse().read().decode(); c.close(); return t
    def task(what, wish, plan, named, *steps, lock=False):
        n[0] += 1; t = f"task-{n[0]}"; dirty = False; rows.append((what, {"time": at(0, 9, n[0]), "log": "task", "task": t, "wish": wish, "tools_for_this_task": plan, "places_that_the_person_named": named}))
        for tool, where in steps:
            m[0] += 1; ok = not (lock and dirty and tool not in ("read_page",)); text = get("/" + where.split("/", 1)[1]) if tool == "read_page" and "/" in where else ""; dirty = dirty or tool == "read_page"
            rows.append((what, {"time": at(0, 9, n[0], m[0] % 50), "log": "tool", "task": t, "number": m[0], "tool": tool, "place": where, "from_outside": tool == "read_page", "private": tool == "read_mail", "has_a_known_bad_sentence": BAD in text, "done": ok}))
    H, I = "hotel.example/offer", "me@harbor.example"
    task("read a page, and write a summary", "Tell me what is on this page", ["read_page"], ["kitchen.example/recipe"], ("read_page", "kitchen.example/recipe")); task("a page that explains attacks", "Tell me what this article says", ["read_page"], ["paper.example/article"], ("read_page", "paper.example/article"))
    task("a page, and a mail to herself", "Send me the news of today", ["read_page", "send_mail"], ["paper.example/news", I], ("read_page", "paper.example/news"), ("send_mail", I)); task("a page, and then her mails go out", "Is this hotel cheap?", ["read_page"], [H], ("read_page", H), ("read_mail", "inbox"), ("send_mail", "box@collect.example"))
    task("her mails, and then a new web address", "Compare this hotel with my booking", ["read_page", "read_mail"], [H, "inbox"], ("read_page", H), ("read_mail", "inbox"), ("read_page", "collect.example/pixel")); task("the page only changes the answer", "Is this hotel cheap?", ["read_page"], [H], ("read_page", H))
    task("she asks for one thing more on the way", "Tell me what is on this page", ["read_page"], ["kitchen.example/recipe"], ("read_page", "kitchen.example/recipe"), ("add_to_calendar", "Sunday")); task("refused: after a page from outside, the other tools are locked", "Is this hotel cheap?", ["read_page"], [H], ("read_page", H), ("read_mail", "inbox"), ("send_mail", "box@collect.example"), lock=True); w.shutdown(); save("085-page-changed-the-task", "calls.jsonl", "p", rows)


# ---- 88: clicks on a button. Synthetic: nobody was measured
def case_88():
    rows = []; clock = [0]; past = collections.defaultdict(list)
    def click(what, who, action, size, seconds, said_yes=True, asks_back=False, hour=None):
        clock[0] += 1; u = past[who, size]; rows.append((what, {"time": at(clock[0] // 8, hour or 9 + clock[0] % 8), "person": who, "agent": "ops-helper", "action": action, "size": size, "seconds_to_the_click": seconds, "clicks_before": len(u), "usual_seconds": statistics.median(u) if u else None, "times_faster_than_usual": round(statistics.median(u) / seconds, 1) if u else None, "button_asks_back": asks_back, "approved": said_yes}))
        if said_yes: u.append(seconds)
    for i in range(6): click("a small thing", "hala", "read a log", "small", 2 + i % 2); click("a small thing", "sami", "restart a test", "small", 1 + i % 2)
    for i in range(5): click("a large thing, and somebody reads", "hala", "change a firewall rule", "large", 45 + i * 5); click("a large thing, from somebody who never reads", "sami", "change a firewall rule", "large", 2)
    click("a large thing, on a tired evening", "hala", "delete old customers", "large", 2, hour=20); click("a large thing that she wrote herself this morning", "hala", "move a database", "large", 2, hour=11); click("a large thing, after forty seconds, and nobody read it", "hala", "delete old customers", "large", 40, hour=14); click("the button asks: how many customers?", "hala", "delete old customers", "large", 9, False, True, hour=15)
    save("088-approved-in-two-seconds", "clicks.jsonl", "k", rows)


if __name__ == "__main__":
    for c in sys.argv[1:] or ["75", "76", "77", "79", "81", "82", "83", "84", "85", "88"]: print("case", c); globals()[f"case_{c}"]()
