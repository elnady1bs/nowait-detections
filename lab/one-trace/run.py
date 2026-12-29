#!/usr/bin/env python3
"""Harmless lab: seven small services answer two orders at the same time, and each one writes its own log line. Can we put the lines back together?
Real HTTP on 127.0.0.1, and the header of the W3C standard (traceparent). The mail service gets its work from a queue, and the queue does not pass the header on.
  python3 lab/one-trace/run.py > lab/one-trace/recorded.jsonl"""
import http.client, json, queue, secrets, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CALLS = {"gateway": ["shop"], "shop": ["stock", "orders"], "orders": ["payments"], "payments": ["ledger"], "stock": [], "ledger": [], "mail": []}
PORT, LOG, LOCK, MAIL = {}, [], threading.Lock(), queue.Queue()


def ask(service, trace, parent):
    c = http.client.HTTPConnection("127.0.0.1", PORT[service]); c.request("GET", "/order", headers={"traceparent": f"00-{trace}-{parent}-01"} if trace else {}); r = c.getresponse(); r.read(); c.close(); return r.status


def service(name):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            t = self.headers.get("traceparent"); trace, parent = t.split("-")[1:3] if t else (secrets.token_hex(16), None); span = secrets.token_hex(8); start = time.time()
            for n in CALLS[name]: ask(n, trace, span)
            if name == "orders": MAIL.put(1)
            with LOCK: LOG.append({"time": f"{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(start))}.{int(start % 1 * 1000):03}Z", "service": name, "trace_id": trace, "span_id": span, "parent_id": parent, "path": self.path, "status": 200})
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
        def log_message(self, *a): pass
    s = ThreadingHTTPServer(("127.0.0.1", 0), H); PORT[name] = s.server_port; threading.Thread(target=s.serve_forever, daemon=True).start()


def run():
    LOG.clear(); [service(n) for n in CALLS]; two = [threading.Thread(target=ask, args=("gateway", None, None)) for _ in range(2)]; [t.start() for t in two]; [t.join() for t in two]
    for _ in range(2): MAIL.get(timeout=5); ask("mail", None, None)
    return sorted(LOG, key=lambda e: e["time"])


if __name__ == "__main__": print("\n".join(json.dumps(e) for e in run()))
