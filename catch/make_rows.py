#!/usr/bin/env python3
"""Writes rows.jsonl for the cases that count, and gives each line and each row the name that the pack and the page use. The recorders and the cutter call it at their end.

  python3 catch/make_rows.py [43 44 ... 100]

The numbers in a row come from catch/windows.py. Only the names are made here: a row takes the name of its last line, or a name from the lists below. Running it again changes nothing."""
import json, pathlib, re, sys
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import windows
folder = lambda n: next(HERE.glob(f"{int(n):03d}-*")) / "events"
short = lambda w: re.sub(r": one line( \([\w ]+\))?$", "", w)
read = lambda d, *files: [{**e, "what": short(e["what"])} for f in files for e in map(json.loads, (d / f).read_text().splitlines())]
def write(p, rows): p.write_text("".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in rows))
def rows(p, named, pre="r"): write(p, [{"id": f"{pre}{i}", "what": w, "event": e} for i, (w, e) in enumerate(named, 1)])

# ---- names that depend on the row. Everything else keeps the name of its last line.
WORKLOAD = {"web": "the release of the shop", "report": "the report of the data team", "cache-warmer": "a stranger’s program at full speed", "cache-cleaner": "a stranger’s program that takes a part", "cache-sleeper": "a stranger’s program that takes almost nothing", "xmrig": "a stranger’s program with a famous name"}
NODE = {"node-1": "a pod took the key and used it from its own address", "node-2": "a pod took the key and used it from the node", "node-3": "a node starts again", "node-4": "the backup of the disk, and one new pod", "node-5": "a pod read a password from the disk"}
TOKEN = {"token-1": "a customer buys, one token for all", "token-2": "a customer buys, one token for all", "token-4": "the newsletter used the token of a customer", "token-5": "a token that is too old", "token-6": "somebody inside orders used the token"}
PAIR = {("newsletter", "payments"): "the newsletter called payments", ("mail", "orders"): "the mail service called orders", ("cache-helper", "payments"): "a new service of the thief called payments", ("gift", "orders"): "a new service of ours started", ("gift", "mail"): "a new service of ours started", ("report", "orders"): "the weekly report"}
DOOR = {"web": "every door in a minute", "gift": "one door every eleven minutes", "monitor": "the monitor visits the open doors", "report": "a service whose database is down", "newsletter": "a service looks for its neighbors", "backoffice": "only the doors that are open"}
HOP = {("pbeesly", "SCRANTON", "NEWYORK"): "an ordinary visit to the domain controller", ("pbeesly", "SCRANTON", "NASHUA"): "from the first laptop to a second one, with the same name", ("pbeesly", "NASHUA", "NEWYORK"): "from the second laptop to the domain controller, with the same name", ("dschrute", "UTICA", "NEWYORK"): "from the laptop to the domain controller, with the same name", ("mscott", "UTICA", "NEWYORK"): "to the domain controller, with the name of its administrator", ("kmalone", "UTICA", "NEWYORK"): "to the domain controller, with a third name", ("kmalone", None, "SCRANTON"): "to another laptop, and no log says from where"}
EVENT = {4662: "object", 4624: "logon", 7045: "service", 5145: "share", 1: "program", 5: "program"}
def hop(w, r):
    k = (r["account"], r["from"], r["to"])
    if k in HOP: return HOP[k]
    assert r["from"] == "172.18.39.2", r; return "somebody comes in from a computer that sends no log"
def right(w, e):
    k = EVENT.get(e.get("EventID")) or e.get("log")
    return k and k + ("" if "rights" not in e else " without a right" if not e["rights"] else " with the right for secrets" if e["rights"] == ["get changes all"] else " with the first right")
log = lambda w, e: e.get("log")
same = lambda w, r: w

# case: the file with the lines, what makes the rows, the name of a row, and what stands in brackets behind a line. None leaves the lines as they are.
PLAN = {
    33: (("audit.jsonl", "cpu.jsonl"), windows.strangers, lambda w, r: WORKLOAD[r["workload"]], None), 34: (("audit.jsonl", "opens.jsonl"), windows.nodes, lambda w, r: NODE[w], None),
    38: (("calls.jsonl",), windows.audiences, lambda w, r: TOKEN.get(w, "a customer buys, a token for each service"), None),
    39: (("calls.jsonl",), windows.pairs, lambda w, r: "the first day of the list" if r["day"] == 1 else PAIR.get((r["caller"], r["callee"]), "a call that we know"), None), 40: (("connections.jsonl",), windows.knocks, lambda w, r: DOOR[w], None),
    44: (("lines.jsonl",), windows.stories, lambda w, r: "the first half of that request" if w.startswith("one request, and the search") and r["trace"] else w, same), 45: (("runs.jsonl",), windows.refs, same, same), 46: (("lines.jsonl", "known.jsonl"), windows.prints, same, same), 48: (("audit.jsonl",), windows.gaps, same, same), 50: (("lines.jsonl",), windows.ends, same, same),
    55: (("clones.jsonl",), windows.cloners, same, same), 56: (("lines.jsonl",), windows.syncs, same, log), 57: (("builds.jsonl",), windows.durations, same, same), 58: (("lines.jsonl",), windows.releases, same, log), 64: (("logins.jsonl",), windows.accounts, same, same),
    86: (("lines.jsonl",), windows.memories, same, right), 89: (("actions.jsonl",), windows.causes, same, right), 90: (("lines.jsonl",), windows.overtime, same, right), 92: (("lines.jsonl",), windows.journeys, same, right),
    97: (("tickets.jsonl",), windows.tickets, lambda w, r: "the same list, one each day: today the trap" if "each day" in w and r["asked_for_the_trap"] else w, right), 98: (("copies.jsonl",), windows.copies, same, right),
    99: (("services.jsonl",), windows.services, lambda w, r: "the attack test runs the shell of Windows as a service" if "attack test runs" in w and "system32" in r["program"].lower() else w, right), 100: (("two-days.jsonl",), windows.hops, hop, None),
}
GIVEN = {33, 34, 38, 39, 40}  # here the name of a row comes from what the row is about, and not from a line
FIRST = {44, 45, 46, 48, 50}  # here a row has the name of its first line


def make(n):
    n = int(n)
    if n in (41, 42, 43): return by_hand(n)
    if n not in PLAN: return
    d = folder(n); files, kind, say, mark = PLAN[n]; E = read(d, *files); W = {id(e["event"]): e["what"] for e in E}
    rows(d / "rows.jsonl", [(say(w if n in GIVEN else W[id(l[0 if n in FIRST else -1])], r), r) for w, l, r in kind([e["event"] for e in E])])
    if n == 57 and (d / "busy.jsonl").exists():
        B = read(d, "busy.jsonl"); W = {id(e["event"]): e["what"] for e in B}
        rows(d / "busy-rows.jsonl", [("busy computer: " + W[id(l[-1])] + (", and it took as long as a thief" if "ordinary" in W[id(l[-1])] and r["longer_by_percent"] >= 7 else ""), r) for _, l, r in kind([e["event"] for e in B])], "q")
    if mark: lines(d, mark)


def lines(d, mark):
    for f in d.iterdir():
        if f.name in ("rows.jsonl", "busy-rows.jsonl", "known.jsonl"): continue
        L = read(d, f.name)
        for e in L: k = None if mark is same else mark(e["what"], e["event"]); e["what"] += ": one line" + (f" ({k})" if k else "")
        write(f, L)


def by_hand(n):
    """Three cases where a row finds its line by something else than its place."""
    d = folder(n)
    if n == 43:
        E = read(d, "exits.jsonl"); W = {(e["event"]["time"][:10], e["event"]["workload"], e["event"]["host"]): e["what"] for e in E}; first = min(k[0] for k in W)
        rows(d / "rows.jsonl", [("the first day of the list" if r["day"] == first else W[(r["day"], w, r["host"])], r) for w, _, r in windows.exits([e["event"] for e in E])]); lines(d, same)
    elif n == 41:
        E = read(d, "messages.jsonl"); W = {e["event"]["message"] + e["event"]["time"]: e["what"].split(": ")[0] for e in E if e["event"]["log"] == "consumer"}
        rows(d / "rows.jsonl", [(W[r["message"] + r["time"]], r) for _, _, r in windows.messages([e["event"] for e in E])])
    else:
        E = read(d, "counts.jsonl"); W = {(e["event"]["run"], e["event"]["caller"]): e["what"].split(": ")[0] for e in E}
        rows(d / "rows.jsonl", [(W[(r["run"], w)], r) for w, _, r in windows.retries([e["event"] for e in E])])


if __name__ == "__main__":
    for c in sys.argv[1:] or [*PLAN, 41, 42, 43]: make(c)
