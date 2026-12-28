import pathlib
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
bursts = load("hunting/roast_bursts.py")
weak = load("hunting/weak_service_accounts.py")
honey = load("policy/honeypot_spn.py")
kdf = load("lab/every-user-password/kdf_cost.py")
md4 = load("lab/every-user-password/md4.py")


def e(who, svc, enc="0x12", t=0, ip="10.0.0.9"):
    return {"EventID": "4769", "TargetUserName": who, "ServiceName": svc,
            "TicketEncryptionType": enc, "IpAddress": ip, "t": t}


# a normal day: each account asks for its own few services, spread out
NORMAL = [e(f"user{i}", f"svc{j}/host", t=i * 600 + j) for i in range(20) for j in range(3)]


def test_quiet_day_is_quiet():
    assert bursts.look(NORMAL) == []


def test_one_account_many_services():
    roast = NORMAL + [e("mallory", f"MSSQLSvc/db{i}.corp:1433", enc="0x17", t=5000 + i * 10) for i in range(25)]
    r = bursts.look(roast)
    assert len(r) == 1 and r[0]["who"] == "mallory"
    assert r[0]["services"] >= 25 and r[0]["rc4_services"] >= 25


def test_machine_accounts_are_ignored():
    # a computer account asking for many services is normal; must not fire
    noise = [e("WEB01$", f"svc{i}/host", enc="0x17", t=i * 5) for i in range(40)]
    assert bursts.look(noise) == []


def test_aes_burst_still_listed_but_no_rc4():
    roast = [e("carol", f"svc{i}/h", enc="0x12", t=100 + i) for i in range(20)]
    r = bursts.look(roast)
    assert len(r) == 1 and r[0]["rc4_services"] == 0


ACCOUNTS = [
    {"name": "svc-sql-reports", "spn": "MSSQLSvc/r:1433", "enctypes": 4, "pwd_age_days": 1500, "pwd_len": 10, "admin": True},
    {"name": "svc-web", "spn": ["HTTP/w"], "enctypes": 0x18, "pwd_age_days": 40, "pwd_len": 30},
    {"name": "gmsa-app$", "spn": "HTTP/app", "managed": "gmsa"},
    {"name": "not-a-service", "enctypes": 4},  # no SPN -> skipped
]


def test_weak_accounts_sorted():
    r = weak.look(ACCOUNTS)
    names = [x["name"] for x in r]
    assert names[0] == "svc-sql-reports"          # RC4 + old + short + admin = worst
    assert "not-a-service" not in names           # no SPN, not a service account
    top = r[0]
    assert top["score"] >= 8 and any("RC4" in w for w in top["why"])
    gm = [x for x in r if x["name"] == "gmsa-app$"][0]
    assert gm["score"] == 0


def test_weak_gate_logic():
    assert any(x["score"] >= 5 for x in weak.look(ACCOUNTS))
    safe = [{"name": "ok", "spn": "x/y", "enctypes": 0x18, "pwd_age_days": 10, "pwd_len": 30}]
    assert not any(x["score"] >= 5 for x in weak.look(safe))


HP = "MSSQLSvc/sql-reports.corp.local:1433"


def test_honeypot_zero_noise():
    assert honey.look(NORMAL, [HP]) == []


def test_honeypot_catches_one_touch():
    logs = NORMAL + [e("mallory", HP, enc="0x17", t=9000)]
    r = honey.look(logs, [HP])
    assert len(r) == 1 and r[0]["who"] == "mallory"


def test_md4_vectors():
    assert md4.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert md4.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


def test_rc4_key_is_nt_hash():
    # NT hash of "password" is a known value; RC4-HMAC key equals it.
    assert kdf.rc4_key("password").hex() == "8846f7eaee8fb117ad06bdd830b7586c"


def test_aes_costs_more_rounds():
    # same input, different cost shape: AES derivation must not equal one hash
    assert kdf.aes_key("password", b"salt") != kdf.rc4_key("password")


@pytest.mark.parametrize("name,event,want", [
    ("kerberoast_rc4_ticket.yml", {"EventID": "4769", "TicketEncryptionType": "0x17", "ServiceName": "MSSQLSvc/db.corp:1433"}, True),
    ("kerberoast_rc4_ticket.yml", {"EventID": "4769", "TicketEncryptionType": "0x12", "ServiceName": "MSSQLSvc/db.corp:1433"}, False),
    ("kerberoast_rc4_ticket.yml", {"EventID": "4769", "TicketEncryptionType": "0x17", "ServiceName": "WEB01$"}, False),
    ("kerberoast_honeypot_touched.yml", {"EventID": "4769", "ServiceName": "MSSQLSvc/sql-reports.corp.local:1433"}, True),
    ("kerberoast_honeypot_touched.yml", {"EventID": "4769", "ServiceName": "MSSQLSvc/real.corp.local:1433"}, False),
])
def test_roast_rules(name, event, want):
    assert matches(rule(name), event) is want
