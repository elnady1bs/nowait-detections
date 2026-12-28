#!/usr/bin/env python3
"""Harmless lab with a real browser: three tricks against four ways to sign in. Who reads the mail at the end?
Everything runs on this computer: one small sign-in server, one other page that is empty, and Chrome. There is no copy of any real page
and no relay in here. The stranger is a few lines of Python that never see the password. Needs: playwright, cryptography, Chrome."""
import base64, hashlib, http.server, json, os, secrets, shutil, threading, urllib.error, urllib.request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from playwright.sync_api import sync_playwright

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode(); un = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
JS = """const b=(x)=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=/g,''),u=(s)=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),(c)=>c.charCodeAt(0));
const post=(p,d)=>fetch(p,{method:'POST',body:JSON.stringify(d||{})}).then((r)=>r.json()); let key;
const bind=async()=>{key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);return b(await crypto.subtle.exportKey('spki',key.publicKey))};
const register=async()=>{const c=await navigator.credentials.create({publicKey:{challenge:new Uint8Array(16),rp:{id:'login.localhost',name:'lab'},user:{id:new Uint8Array(8),name:'mona',displayName:'Mona'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',userVerification:'required'}}});return post('/pk/register',{id:c.id,key:b(c.response.getPublicKey())})};
const passkey=async(bound)=>{const {challenge}=await post('/pk/challenge'),c=await navigator.credentials.get({publicKey:{challenge:u(challenge),rpId:'login.localhost',userVerification:'required'}});return post('/pk/verify',{id:c.id,client:b(c.response.clientDataJSON),auth:b(c.response.authenticatorData),sig:b(c.response.signature),bind:bound?await bind():null})};
const code=async(v)=>post('/code',{code:v}); const approve=(c)=>post('/device/approve',{code:c});
const mail=async()=>{const {nonce}=await post('/nonce');return post('/mail',{nonce,proof:key?b(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,new TextEncoder().encode(nonce))):null})};"""


class S:  # the state of the sign-in server
    def __init__(self, device_code=True): self.keys, self.sess, self.dev, self.chal, self.nonce, self.device_code, self.otp = {}, {}, {}, set(), set(), device_code, str(secrets.randbelow(900000) + 100000)


def handler(st):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def out(self, d, code=200, cookie=None, html=False):
            b = d.encode() if html else json.dumps(d).encode(); self.send_response(code); self.send_header("Content-Type", "text/html" if html else "application/json"); self.send_header("Content-Length", str(len(b)))
            if cookie: self.send_header("Set-Cookie", f"s={cookie}; HttpOnly; SameSite=Lax; Path=/")
            self.end_headers(); self.wfile.write(b)
        def session(self, bind=None): k = secrets.token_hex(16); st.sess[k] = bind; return k
        def me(self):
            c = self.headers.get("Cookie", ""); k = c.split("s=")[-1].split(";")[0]; return k if k in st.sess else None
        def do_GET(self): self.out("<!doctype html><title>lab</title><script>" + JS + "</script>", html=True)
        def do_POST(self):
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}"); p = self.path
            if p == "/code":
                if d.get("code") != st.otp: return self.out({"no": "wrong code"}, 401)
                return self.out({"ok": 1}, cookie=self.session())
            if p == "/pk/register": st.keys[d["id"]] = serialization.load_der_public_key(un(d["key"])); return self.out({"ok": 1})
            if p == "/pk/challenge": c = b64(secrets.token_bytes(32)); st.chal.add(c); return self.out({"challenge": c})
            if p == "/pk/verify":
                c = json.loads(un(d["client"])); port = self.server.server_port
                try:
                    assert c["origin"] == f"http://login.localhost:{port}" and c["challenge"] in st.chal; st.chal.discard(c["challenge"])
                    st.keys[d["id"]].verify(un(d["sig"]), un(d["auth"]) + hashlib.sha256(un(d["client"])).digest(), ec.ECDSA(hashes.SHA256()))
                except (AssertionError, KeyError, InvalidSignature): return self.out({"no": "refused"}, 401)
                return self.out({"ok": 1}, cookie=self.session(d.get("bind")))
            if p == "/device/start":
                if not st.device_code: return self.out({"no": "device code is blocked"}, 403)
                k, c = secrets.token_hex(16), secrets.token_hex(4).upper(); st.dev[k] = [c, False]; return self.out({"device": k, "code": c})
            if p == "/device/approve":
                if not self.me(): return self.out({"no": "sign in first"}, 401)
                for v in st.dev.values():
                    if v[0] == d["code"]: v[1] = True
                return self.out({"ok": 1})
            if p == "/device/token": v = st.dev.get(d.get("device")); return self.out({"ok": 1}, cookie=self.session()) if v and v[1] else self.out({"no": "waiting"}, 401)
            if p == "/nonce": n = secrets.token_hex(12); st.nonce.add(n); return self.out({"nonce": n})
            if p == "/mail":
                k = self.me()
                if not k: return self.out({"no": "no session"}, 401)
                if st.sess[k]:  # this session belongs to a key that never leaves the browser
                    try:
                        assert d.get("nonce") in st.nonce and d.get("proof"); st.nonce.discard(d["nonce"]); r = un(d["proof"])
                        serialization.load_der_public_key(un(st.sess[k])).verify(utils.encode_dss_signature(int.from_bytes(r[:32], "big"), int.from_bytes(r[32:], "big")), d["nonce"].encode(), ec.ECDSA(hashes.SHA256()))
                    except (AssertionError, InvalidSignature): return self.out({"no": "wrong device"}, 401)
                return self.out({"mail": "FAKE-7731"})
            self.out({"no": "?"}, 404)
    return H


class Stranger:  # another computer: no browser, no password
    def __init__(self, port): self.u, self.c = f"http://127.0.0.1:{port}", None
    def post(self, p, d=None):
        r = urllib.request.Request(self.u + p, json.dumps(d or {}).encode(), {"Cookie": f"s={self.c}"} if self.c else {})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r) as x:
                if x.headers.get("Set-Cookie"): self.c = x.headers["Set-Cookie"].split("s=")[1].split(";")[0]
                return json.load(x)
        except urllib.error.HTTPError as e: return json.load(e)
    def mail(self): return "in" if self.post("/mail").get("mail") else "out"


def one(browser, kind, device_code, bound):
    st = S(device_code); srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler(st)); threading.Thread(target=srv.serve_forever, daemon=True).start(); port = srv.server_port
    real, other = f"http://login.localhost:{port}/", f"http://help.localhost:{port}/"; ctx = browser.new_context(); pg = ctx.new_page(); cdp = ctx.new_cdp_session(pg)
    cdp.send("WebAuthn.enable"); cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    pg.goto(real)
    if kind == "passkey": pg.evaluate("register()")
    sign_in = lambda: pg.evaluate("(c)=>code(c)", st.otp) if kind == "code" else pg.evaluate("(b)=>passkey(b)", bound)
    out = {}
    # 1. A page with another name asks for the same thing
    s = Stranger(port); pg.goto(other)
    if kind == "code": s.post("/code", {"code": pg.evaluate("(c)=>c", st.otp)}); out["false page"] = s.mail()  # she types it, he uses it
    else: out["false page"] = "out" if pg.evaluate("navigator.credentials.get({publicKey:{challenge:new Uint8Array(16),rpId:'login.localhost'}}).then(()=>'signed',(e)=>e.name)") == "SecurityError" else "in"
    # 2. He starts a device sign-in, she types his short code on the real page
    s = Stranger(port); d = s.post("/device/start"); pg.goto(real); sign_in()
    if "code" in d: pg.evaluate("(c)=>approve(c)", d["code"]); s.post("/device/token", {"device": d["device"]})
    out["short code"] = s.mail()
    # 3. He has a copy of her session
    ctx.clear_cookies(); pg.goto(real); sign_in(); assert pg.evaluate("mail()").get("mail"), "the owner must be able to read"
    s = Stranger(port); s.c = next(c["value"] for c in ctx.cookies() if c["name"] == "s"); out["copied session"] = s.mail()
    ctx.close(); srv.shutdown(); return out


CASES = [("Code from an app", "code", True, False), ("Passkey", "passkey", True, False), ("Passkey, device code blocked", "passkey", False, False), ("The same, session tied to the device", "passkey", False, True)]


def main():
    exe = next((p for p in ("google-chrome", "chromium", "chrome") if shutil.which(p)), None)
    with sync_playwright() as p:
        b = p.chromium.launch(**({"executable_path": shutil.which(exe)} if exe else {})); print("Chrome", b.version)
        print(f"{'How she signs in':40}{'false page':14}{'short code':14}{'copied session':14}"); rows = []
        for n, *c in CASES: r = one(b, *c); rows.append((n, r)); print(f"{n:40}" + "".join(f"{v:14}" for v in r.values()))
        b.close()
    return rows


if __name__ == "__main__":
    main()
