#!/usr/bin/env python3
"""The token that signed itself, offline. We model two verifiers and three
tokens. The naive verifier reads the token's own alg to decide how to check it;
the strict verifier pins RS256 and ignores the header. We do not use real crypto:
a "valid RS256 signature" needs the private key, which the attacker lacks; alg
none needs nothing; and HS256 "signed with the public key" is something the
attacker can produce, because the public key is public.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

PRIVATE_KEY = "rsa-private"   # only the auth service has this
PUBLIC_KEY = "rsa-public"     # everyone has this

def make_token(alg, claims, sig_key):
    """sig_key is what the forger signs with (or None for no signature)."""
    return {"alg": alg, "claims": claims, "sig_key": sig_key}

def naive_verify(tok):
    """Trusts the token's own alg to pick the check (the vulnerability)."""
    alg = tok["alg"]
    if alg == "none":
        return True  # no signature required, trusts the claims
    if alg == "HS256":
        # verifies HMAC using whatever key it has on hand: the public key
        return tok["sig_key"] == PUBLIC_KEY
    if alg == "RS256":
        return tok["sig_key"] == PRIVATE_KEY
    return False

def strict_verify(tok):
    """Pins RS256 and verifies against the public key of the real signer only."""
    if tok["alg"] != "RS256":
        return False                      # rejects none and HS256 outright
    return tok["sig_key"] == PRIVATE_KEY  # only the real private key makes a valid RS256 sig

def main():
    tokens = {
        "genuine (RS256, real key)": make_token("RS256", {"sub": "alice", "role": "user"}, PRIVATE_KEY),
        "forged (alg none)": make_token("none", {"sub": "alice", "role": "admin"}, None),
        "forged (HS256 w/ public key)": make_token("HS256", {"sub": "alice", "role": "admin"}, PUBLIC_KEY),
    }
    out = ["The token that signed itself", "=" * 40, ""]
    out.append(f"{'token':34}{'naive verifier':>16}{'strict verifier':>18}")
    for name, tok in tokens.items():
        n = "accepts" if naive_verify(tok) else "rejects"
        s = "accepts" if strict_verify(tok) else "rejects"
        mark = "  <-- forgery let in" if (n == "accepts" and "forged" in name) else ""
        out.append(f"{name:34}{n:>16}{s:>18}{mark}")
    out.append("")
    out.append("Reading it")
    out.append("-" * 40)
    out.append("The naive verifier let the token choose the check. For alg none")
    out.append("it checked nothing; for HS256 it used the public key as the")
    out.append("secret, which the attacker also has. Both forged admin tokens")
    out.append("were accepted. The strict verifier pinned RS256 and checked the")
    out.append("real signer's key, so only the genuine token passed. The fix is")
    out.append("that the caller names the algorithm, never the token.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
