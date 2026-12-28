import json
from test_session import load

scope = load("hunting/agent_identity_scope.py")
crossed = load("hunting/agent_crossed_tenants.py")
lab = load("lab/shared-agent/run.py")


def test_pooled_identity_spanning_tenants_is_flagged():
    rows = {r["name"]: r for r in scope.scan([
        {"name": "pooled", "identity": "pooled", "tenants": ["a", "b", "c"]},
        {"name": "broker", "identity": "per_request", "tenants": ["a", "b"], "on_behalf_of": True},
        {"name": "one-tenant", "identity": "per_tenant", "tenants": ["a"]},
    ])}
    assert rows["pooled"]["bad"] is True
    assert rows["broker"]["bad"] is False
    assert rows["one-tenant"]["bad"] is False


def test_on_behalf_of_overrides_a_broad_identity():
    # even a pooled identity is safe if it acts for the requester
    bad, _ = scope.grade({"name": "x", "identity": "pooled", "tenants": ["a", "b"], "on_behalf_of": True})
    assert bad is False


def test_per_tenant_with_many_tenants_is_still_a_crossing():
    bad, _ = scope.grade({"name": "x", "identity": "per_tenant", "tenants": ["a", "b"]})
    assert bad is True


def test_log_hunt_flags_cross_tenant_and_respects_allow():
    log = [
        json.dumps({"requester_tenant": "acme", "resource_tenant": "acme", "action": "read", "resource": "r1"}),
        json.dumps({"requester_tenant": "acme", "resource_tenant": "globex", "action": "read", "resource": "r2"}),
        json.dumps({"requester": "support@vendor", "requester_tenant": "acme", "resource_tenant": "globex",
                    "action": "read", "resource": "r3"}),
    ]
    hits = crossed.look(log)
    assert len(hits) == 2  # the two crossings
    allowed = crossed.look(log, allow={"support@vendor"})
    assert len(allowed) == 1  # the support engineer is allow-listed


def test_lab_pooled_leaks_and_broker_refuses():
    # pooled agent returns another tenant's resource
    verb, owner = lab.pooled_agent("acme", "invoices/globex-01")
    assert verb == "answered" and owner == "globex"
    # broker refuses the cross-tenant read
    verb2, _ = lab.scoped_broker("acme", lab.ACME_USER_CAN, "invoices/globex-01")
    assert verb2.startswith("refused")
    # broker still serves the asker's own resource
    verb3, _ = lab.scoped_broker("acme", lab.ACME_USER_CAN, "invoices/acme-01")
    assert verb3 == "answered"
