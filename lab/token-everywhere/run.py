#!/usr/bin/env python3
"""One token, three services: who accepts it? This is the whole attack, offline
and defensive. We mint one token for the orders service, then present it to three
services, each validating two ways: the common lazy way (signature and expiry
only) and the strict way (also issuer, audience and scope). It signs with a lab
secret and calls no network.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "policy"))
import importlib.util
s = importlib.util.spec_from_file_location("tc", os.path.join(ROOT, "policy/token_check.py"))
tc = importlib.util.module_from_spec(s); s.loader.exec_module(tc)

KEY = b"lab-shared-dev-secret-not-a-real-one"
ISS = "https://auth.corp"
NOW = 1_700_000_000
HDR = {"alg": "HS256", "typ": "at+jwt"}

# the token the orders service legitimately gets
TOKEN = tc.sign(HDR, {"iss": ISS, "aud": "orders-api", "sub": "svc-web",
                      "scope": "orders:read", "jti": "t-9001", "exp": NOW + 300}, KEY)

SERVICES = ["orders-api", "billing-api", "admin-api"]

def lazy_accepts(token):
    """Signature and expiry only -- the common, wrong way."""
    try:
        h, p, sgn = token.split(".")
        want = tc._b64url(__import__("hmac").new(KEY, f"{h}.{p}".encode(),
               __import__("hashlib").sha256).digest())
        import hmac as _h
        if not _h.compare_digest(want, sgn): return False
        import json
        exp = json.loads(tc._b64url_decode(p)).get("exp", 0)
        return NOW < int(exp)
    except Exception:
        return False

def main():
    out = ["One token for orders-api, presented to three services",
           "=" * 54,
           "The token was minted for orders-api only.", ""]
    lazy_open, strict_open = [], []
    for svc in SERVICES:
        lazy = lazy_accepts(TOKEN)
        strict_ok, why = tc.verify(TOKEN, KEY, svc, ISS, None, NOW)
        out.append(f"{svc}")
        out.append(f"  lazy   (signature + expiry only): {'ACCEPT' if lazy else 'reject'}")
        out.append(f"  strict (+ issuer, audience, scope): {'ACCEPT' if strict_ok else 'reject'}  -- {why}")
        out.append("")
        if lazy: lazy_open.append(svc)
        if strict_ok: strict_open.append(svc)
    out.append("Blast radius")
    out.append("-" * 54)
    out.append(f"  lazy validation:   the token opens {len(lazy_open)} services: {', '.join(lazy_open)}")
    out.append(f"  strict validation: the token opens {len(strict_open)} service: {', '.join(strict_open)}")
    out.append("")
    out.append("Reading it")
    out.append("-" * 54)
    out.append("Every service shares one issuer, so every token has a valid")
    out.append("signature everywhere. The lazy check passes on all three, so a")
    out.append("token stolen from the orders service opens billing and admin too.")
    out.append("The strict check reads the audience claim and sees the token was")
    out.append("minted for orders-api, so billing and admin refuse it. One line of")
    out.append("validation is the difference between one service and three.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(HERE, "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
