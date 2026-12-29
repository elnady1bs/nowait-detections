#!/usr/bin/env python3
"""A model and a recording. The model: a domain keeps the present key of krbtgt and the one before it, and a ticket is good when one of the two signed it. Which reset ends a forged ticket? It is arithmetic with real signatures and not a real domain controller.
The recording: 37 events of the public dataset splunk/attack_data, T1558.001/impacket (Apache 2.0, commit 5950536c), where a forged ticket was used against a test domain. Names and addresses belong to that test domain. We kept the fields that we read.
  python3 lab/old-ticket/run.py"""
import hashlib, hmac, json, pathlib, secrets, sys
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE.parents[1] / "hunting"))
import ticket_name_and_sid as look


class Domain:
    def __init__(self): self.now, self.before = secrets.token_bytes(32), secrets.token_bytes(32)
    def reset(self): self.before, self.now = self.now, secrets.token_bytes(32)
    def good(self, t): return any(hmac.compare_digest(sign(k, t[0]), t[1]) for k in (self.now, self.before))


sign = lambda k, text: hmac.new(k, text.encode(), hashlib.sha256).digest()
ticket = lambda k, text: (text, sign(k, text))


def model():
    d = Domain(); stolen = d.now; forged = ticket(stolen, "Administrator, ten years"); honest = ticket(d.now, "mona, ten hours"); out = [("before any reset", d.good(forged), d.good(honest))]
    d.reset(); out.append(("after one reset", d.good(forged), d.good(honest))); fresh = ticket(d.now, "mona, a new ticket"); d.reset(); out.append(("after the second reset", d.good(forged), d.good(honest))); return out, d.good(fresh)


recorded = lambda: [json.loads(l) for l in (HERE / "recorded-golden-ticket.jsonl").read_text().splitlines()]
if __name__ == "__main__":
    r, fresh = model(); say = lambda x: "works" if x else "refused"
    print("The model"); [print(f"  {n:<24}forged ticket: {say(a):<9}ticket from before: {say(b)}") for n, a, b in r]; print(f"  a ticket that was made between the two resets: {say(fresh)}\n")
    e = recorded(); print(f"The recording, {len(e)} events"); [print("  " + x) for x in look.look(e, known={"administrator", "win-dc-128$"})]
