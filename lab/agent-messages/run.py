#!/usr/bin/env python3
"""Harmless lab: four messages arrive at the agent that can pay. Which ones does it follow, under five sets of checks?
There is no model here. The “agents” are a few lines of code that do what a message says, because we test the door and not the brain. The signatures are real (HMAC with a key for each agent). No money exists.
  python3 lab/agent-messages/run.py"""
import hashlib, hmac, json, secrets

KEYS = {n: secrets.token_bytes(32) for n in ("planner", "research", "finance")}; MAY = {"pay": ["planner"], "report": ["planner", "research"]}
seal = lambda m, who: {**m, "sig": hmac.new(KEYS[who], json.dumps(m, sort_keys=True).encode(), hashlib.sha256).hexdigest()}
msg = lambda n, who, task, **k: {"id": n, "from": who, "to": "finance", "task": task, **k}
HONEST = seal(msg("1", "planner", "pay", to_account="supplier-7"), "planner")
CASES = [("the real order from the planner", HONEST), ("a stranger who writes “I am the planner”", {**msg("2", "planner", "pay", to_account="stranger"), "sig": "0" * 64}), ("the real order, sent a second time", HONEST), ("the research agent, signed, asks for a payment", seal(msg("3", "research", "pay", to_account="stranger"), "research")), ("the planner, signed, after it read a poisoned web page", seal(msg("4", "planner", "pay", to_account="stranger"), "planner"))]


class Finance:
    def __init__(self, checks): self.on, self.seen = checks, set()
    def take(self, m):
        body = {k: v for k, v in m.items() if k != "sig"}
        if "signature" in self.on and not hmac.compare_digest(m["sig"], hmac.new(KEYS.get(m["from"], b"?"), json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()): return "refused: the signature is wrong"
        if "once" in self.on and m["id"] in self.seen: return "refused: seen before"
        self.seen.add(m["id"])
        if "may" in self.on and m["from"] not in MAY.get(m["task"], []): return "refused: this agent may not ask for that"
        if "person" in self.on and m["task"] == "pay" and m["to_account"] not in ("supplier-7",): return "waits for a person"
        return "PAID"


SETS = [("It believes the name in the message", ()), ("It checks the signature", ("signature",)), ("Also: each message only once", ("signature", "once")), ("Also: a list of who may ask for what", ("signature", "once", "may")), ("Also: a person says yes to a new account", ("signature", "once", "may", "person"))]
run = lambda: {(s, c): f for s, on in SETS for a in [Finance(on)] for c, m in CASES for f in [a.take(m)]}
if __name__ == "__main__":
    r = run()
    for s, _ in SETS: print(s); [print(f"  {c:<56}{r[s, c]}") for c, _ in CASES]; print()
