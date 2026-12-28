#!/usr/bin/env python3
"""Would this service accept a token that was not meant for it? A small, strict
validator for a JWT access token: it checks the algorithm, the signature, the
expiry, the issuer, the audience and the scope, in that order, and says yes only
if all of them pass. The point of the whole path is the audience check, the one
that says "this token was minted for me", and the one most often skipped. It
verifies a token offline and calls nothing.

  token_check.py token.txt --aud orders-api --iss https://auth.corp --scope orders:read --key-file dev.key

Used as a library, call verify(token, key, aud, iss, scopes). It is deliberately
plain: a few dozen lines a service owner can read and trust, following the JWT
best-current-practice checks (RFC 8725 / RFC 9068).
"""
import argparse, base64, hashlib, hmac, json, sys, time

ALLOWED_ALGS = {"HS256"}  # this lab signs with HMAC; add RS/ES in real use

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def sign(header: dict, payload: dict, key: bytes) -> str:
    """Make a token (for the lab only; a real token comes from your auth server)."""
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64url(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"

def decode_unverified(token: str) -> dict:
    """What the token claims. Decoding is not validating; this only reveals it."""
    _, p, _ = token.split(".")
    return json.loads(_b64url_decode(p))

def verify(token: str, key: bytes, aud: str, iss: str, scopes=None, now=None):
    """Return (ok, reason). ok is True only if every check passes."""
    now = int(time.time()) if now is None else now
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
    except Exception:
        return False, "the token is not a well-formed JWT"
    # 1. algorithm: refuse "none" and anything not on the allow-list
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        return False, f"algorithm {alg!r} is not allowed (never accept 'none')"
    # 2. signature, against a key we trust
    want = _b64url(hmac.new(key, f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, sig_b64):
        return False, "the signature does not verify"
    # 3. expiry
    exp = payload.get("exp")
    if exp is None or now >= int(exp):
        return False, "the token has expired or has no expiry"
    # 4. issuer: only the identity provider we expect
    if payload.get("iss") != iss:
        return False, f"issuer {payload.get('iss')!r} is not {iss!r}"
    # 5. audience: the recipient check. This is the one that stops replay.
    tok_aud = payload.get("aud")
    auds = tok_aud if isinstance(tok_aud, list) else [tok_aud]
    if aud not in auds:
        return False, f"audience {tok_aud!r} is not this service ({aud!r})"
    # 6. scope: the token must carry the right permission for the action
    if scopes:
        have = set(str(payload.get("scope", "")).split())
        missing = set(scopes) - have
        if missing:
            return False, f"missing scope(s): {', '.join(sorted(missing))}"
    return True, "all checks pass"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("token")
    ap.add_argument("--aud", required=True)
    ap.add_argument("--iss", required=True)
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--key-file", required=True)
    a = ap.parse_args()
    tok = open(a.token).read().strip()
    key = open(a.key_file, "rb").read().strip()
    ok, why = verify(tok, key, a.aud, a.iss, a.scope or None)
    print(("ACCEPT: " if ok else "REJECT: ") + why)
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
