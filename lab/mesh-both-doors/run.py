#!/usr/bin/env python3
"""Harmless lab: one service that takes encrypted and plain calls on the same port, as a mesh does in its permissive mode. Real sockets, real certificates, all on 127.0.0.1. It is our own small proxy and not Istio.
Needs: pip install cryptography
  python3 lab/mesh-both-doors/run.py"""
import datetime, pathlib, socket, ssl, tempfile, threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def certs(d):
    now = datetime.datetime.now(datetime.timezone.utc); name = lambda n: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)]); ck = ec.generate_private_key(ec.SECP256R1())
    base = lambda n, k: x509.CertificateBuilder().subject_name(name(n)).issuer_name(name("lab-ca")).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
    ca = base("lab-ca", ck).add_extension(x509.BasicConstraints(True, None), True).add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True).add_extension(x509.SubjectKeyIdentifier.from_public_key(ck.public_key()), False).sign(ck, hashes.SHA256())
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for n in ("shop", "payments"):
        k = ec.generate_private_key(ec.SECP256R1()); c = base(n, k).add_extension(x509.SubjectAlternativeName([x509.DNSName(n)]), False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False).sign(ck, hashes.SHA256())
        (d / f"{n}.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + c.public_bytes(serialization.Encoding.PEM))


def serve(d, strict, only):
    """payments. strict: no plain calls. only: the one caller that may ask, or None."""
    l = socket.create_server(("127.0.0.1", 0)); x = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=d / "ca.pem"); x.load_cert_chain(d / "payments.pem"); x.verify_mode = ssl.CERT_REQUIRED
    def one(s):
        try:
            tls = s.recv(1, socket.MSG_PEEK) == b"\x16"  # the first byte of every TLS hello
            if not tls and strict: return s.close()
            who = "nobody"
            if tls: s = x.wrap_socket(s, server_side=True); who = dict(p[0] for p in s.getpeercert()["subject"])["commonName"]
            s.recv(4096); ok = only is None or who == only
            s.sendall(f"HTTP/1.1 {'200 OK' if ok else '403 Forbidden'}\r\nConnection: close\r\n\r\ncaller={who}".encode()); s.close()
        except OSError: s.close()
    def loop():
        while True:
            try: c, _ = l.accept()
            except OSError: return
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start(); return l


def ask(port, d=None, wire=None):
    """One call. With d: with the certificate of shop. wire: a list that gets the bytes as somebody on the network sees them."""
    try:
        t = socket.create_server(("127.0.0.1", 0)); up = socket.create_connection(("127.0.0.1", port), 5)
        def tap():
            a, _ = t.accept()
            def pump(x, y):
                try:
                    while b := x.recv(4096): (wire is not None) and wire.append(b); y.sendall(b)
                except OSError: pass
                try: y.shutdown(socket.SHUT_WR)
                except OSError: pass
            threading.Thread(target=pump, args=(a, up), daemon=True).start(); pump(up, a); a.close()
        threading.Thread(target=tap, daemon=True).start(); s = socket.create_connection(t.getsockname(), 5)
        if d: c = ssl.create_default_context(cafile=d / "ca.pem"); c.load_cert_chain(d / "shop.pem"); s = c.wrap_socket(s, server_hostname="payments")
        s.sendall(b"POST /refund HTTP/1.1\r\nAuthorization: Bearer invented-token\r\n\r\n"); s.settimeout(5); r = b""
        while b := s.recv(4096): r += b
        return (r.split(b" ")[1].decode() + ", " + r.rsplit(b"\r\n", 1)[1].decode()) if r else "refused"
    except OSError: return "refused"


def run():
    out = {}
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t); certs(d)
        for name, strict, only in (("accepts both", False, None), ("accepts both, with a list of callers", False, "shop"), ("asks for a certificate", True, None), ("asks for a certificate, with a list of callers", True, "shop")):
            l = serve(d, strict, only); p = l.getsockname()[1]; w1, w2 = [], []; out[name] = {"shop": ask(p, d, w1), "stranger": ask(p, None, w2), "token_on_wire_shop": b"invented-token" in b"".join(w1), "token_on_wire_plain": b"invented-token" in b"".join(w2)}; l.close()
    return out


if __name__ == "__main__":
    for n, r in run().items(): print(f"Payments {n}\n  shop, with its certificate     {r['shop']}\n  a stranger, a plain call       {r['stranger']}\n  the token on the wire: {'readable' if r['token_on_wire_shop'] else 'hidden'} when shop calls, {'readable' if r['token_on_wire_plain'] else 'hidden'} in the plain call\n")
