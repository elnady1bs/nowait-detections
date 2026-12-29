#!/usr/bin/env python3
"""Harmless lab: a small web API that saves a profile, written in four ways. A user sends one field more than the page does. Real HTTP on 127.0.0.1, invented users.
  python3 lab/hidden-field/run.py"""
import http.client, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FRESH = lambda: {"id": 42, "name": "Mona", "phone": "1", "role": "user", "tenant": "a", "address": {"city": "Dubai"}, "settings": {"theme": "light", "beta": False}}
MAY = {"name": str, "phone": str, "settings": {"theme": str}}


def everything(u, b): u.update(b); return 200
def forbidden_list(u, b):  # the usual repair: name what is dangerous
    for k in ("role", "isAdmin"): b.pop(k, None)
    u.update(b); return 200
def allowed(u, b, may=MAY):  # keep what is on the list, drop the rest without a word
    for k, t in may.items():
        if k in b: (allowed(u[k], b[k], t) if isinstance(t, dict) and isinstance(b[k], dict) else u.__setitem__(k, b[k]) if isinstance(t, type) and isinstance(b[k], t) else None)
    return 200
def unknown(b, may=MAY): return [k for k, v in b.items() if k not in may or (isinstance(may[k], dict) and (not isinstance(v, dict) or unknown(v, may[k])))]
def strict(u, b): return 400 if unknown(b) else allowed(u, b)


WAYS = [("It saves everything", everything), ("A list of forbidden fields", forbidden_list), ("A list of allowed fields", allowed), ("A list, and an error for the rest", strict)]
TRIES = [("an honest change of the name", {"name": "Mona A."}, lambda u: u["name"] == "Mona A."), ("role: admin", {"name": "x", "role": "admin"}, lambda u: u["role"] == "admin"), ("tenant: b, the data of another company", {"name": "x", "tenant": "b"}, lambda u: u["tenant"] == "b"), ("settings.beta, one level deeper", {"settings": {"theme": "dark", "beta": True}}, lambda u: u["settings"].get("beta") is True)]


def run():
    out = {}
    for name, way in WAYS:
        for what, body, worked in TRIES:
            user = FRESH()
            class H(BaseHTTPRequestHandler):
                def do_PATCH(self): c = way(user, json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(c); self.send_header("Content-Length", "0"); self.end_headers()
                def log_message(self, *a): pass
            s = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); c = http.client.HTTPConnection("127.0.0.1", s.server_port); c.request("PATCH", "/users/42", json.dumps(body)); code = c.getresponse().status; c.close(); s.shutdown(); s.server_close()
            out[name, what] = (code, bool(worked(user)))
    return out


if __name__ == "__main__":
    r = run()
    for n, _ in WAYS: print(n); [print(f"  {w:<42}{r[n, w][0]}, {'saved' if r[n, w][1] else 'not saved'}") for w, _, _ in TRIES]; print()
