import pathlib
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
tc = load("policy/token_check.py")
reuse = load("hunting/token_reuse.py")
lab = load("lab/token-everywhere/run.py")

KEY = b"test-secret"
ISS = "https://auth.corp"
NOW = 1_700_000_000
HDR = {"alg": "HS256", "typ": "at+jwt"}


def tok(aud="orders-api", iss=ISS, scope="orders:read", exp=NOW + 300, **extra):
    p = {"iss": iss, "aud": aud, "scope": scope, "exp": exp, **extra}
    return tc.sign(HDR, p, KEY)


def test_right_service_accepts():
    ok, why = tc.verify(tok(), KEY, "orders-api", ISS, ["orders:read"], NOW)
    assert ok, why


def test_wrong_audience_rejected():
    ok, why = tc.verify(tok(aud="orders-api"), KEY, "billing-api", ISS, None, NOW)
    assert not ok and "audience" in why


def test_list_audience_matches_member():
    ok, _ = tc.verify(tok(aud=["orders-api", "billing-api"]), KEY, "billing-api", ISS, None, NOW)
    assert ok


def test_expired_rejected():
    ok, why = tc.verify(tok(exp=NOW - 1), KEY, "orders-api", ISS, None, NOW)
    assert not ok and "expired" in why


def test_wrong_issuer_rejected():
    ok, why = tc.verify(tok(iss="https://evil"), KEY, "orders-api", ISS, None, NOW)
    assert not ok and "issuer" in why


def test_bad_signature_rejected():
    t = tok()[:-2] + ("aa" if not tok().endswith("aa") else "bb")
    ok, why = tc.verify(t, KEY, "orders-api", ISS, None, NOW)
    assert not ok and "signature" in why


def test_alg_none_rejected():
    t = tc.sign({"alg": "none"}, {"iss": ISS, "aud": "orders-api", "exp": NOW + 10}, KEY)
    ok, why = tc.verify(t, KEY, "orders-api", ISS, None, NOW)
    assert not ok and "none" in why


def test_missing_scope_rejected():
    ok, why = tc.verify(tok(scope="orders:read"), KEY, "orders-api", ISS, ["orders:write"], NOW)
    assert not ok and "scope" in why


def test_decode_is_not_verify():
    # decoding reveals claims but is not validation
    claims = tc.decode_unverified(tok(aud="x"))
    assert claims["aud"] == "x"


# --- log-side hunt ---
def ev(service, aud, jti, t=0):
    return {"service": service, "aud": aud, "jti": jti, "t": t}


def test_cross_audience_flagged():
    events = [ev("orders-api", "orders-api", "a1"),
              ev("billing-api", "orders-api", "a1")]  # A's token hit billing
    r = reuse.look(events)
    assert len(r["cross_audience"]) == 1
    assert r["cross_audience"][0]["service"] == "billing-api"


def test_passport_flagged():
    events = [ev(s, s, "roamer") for s in ["a", "b", "c", "d"]]  # one token, 4 services
    r = reuse.look(events, fanout=3)
    assert len(r["passports"]) == 1 and len(r["passports"][0]["services"]) == 4


def test_normal_single_service_is_quiet():
    events = [ev("orders-api", "orders-api", f"t{i}") for i in range(10)]
    r = reuse.look(events)
    assert r["cross_audience"] == [] and r["passports"] == []


# --- the lab ---
def test_lab_lazy_opens_all_three():
    assert lab.lazy_accepts(lab.TOKEN) is True
    opened = [s for s in lab.SERVICES
              if tc.verify(lab.TOKEN, lab.KEY, s, lab.ISS, None, lab.NOW)[0]]
    assert opened == ["orders-api"]  # strict opens only one


def test_lab_token_is_for_orders_only():
    claims = tc.decode_unverified(lab.TOKEN)
    assert claims["aud"] == "orders-api"
