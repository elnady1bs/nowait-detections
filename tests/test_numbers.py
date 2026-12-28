import json, pathlib
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
doors, counts, two, lab = load("hunting/doors_with_numbers.py"), load("hunting/who_counts.py"), load("policy/two_customers.py"), load("lab/change-one-number/run.py")
API = {"openapi": "3.0.0", "security": [{"login": []}], "paths": {
    "/invoices/{id}": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}], "get": {"responses": {"200": {}, "404": {}}}, "delete": {"responses": {"204": {}}}},
    "/invoices": {"get": {"parameters": [{"name": "customerId", "in": "query", "schema": {"type": "string"}}, {"name": "page", "in": "query"}], "responses": {"200": {}, "403": {}}}},
    "/transfer": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/T"}}}}, "responses": {"200": {}}}},
    "/v1/old/{no}": {"get": {"security": [], "parameters": [{"name": "no", "in": "path", "schema": {"type": "integer"}}], "responses": {"200": {}}}}, "/health": {"get": {"responses": {"200": {}}}}},
    "components": {"schemas": {"T": {"type": "object", "properties": {"from": {"type": "object", "properties": {"account_id": {"type": "string"}}}, "amount": {"type": "number"}}}}}}


def test_doors():
    R = doors.look(API); n = [r["door"] for r in R]; by = {r["door"]: r for r in R}
    assert n[0] == "GET /v1/old/{no}" and len(R) == 5 and "GET /health" not in n
    assert by["POST /transfer"]["ids"] == ["account_id (body)"] and "it changes something" in by["DELETE /invoices/{id}"]["why"] and by["GET /invoices"]["ids"] == ["customerId (query)"]
    assert by["GET /invoices/{id}"]["why"] == ["numbers that can be counted"]
    p = doors.plan(R); assert {d["path"] for d in p["doors"]} >= {"/invoices?customerId={customerId}", "/invoices/{id}"} and p["a"]["own"]["id"]


e = lambda who, p, code=200, t=0: {"t": f"{t:05}", "who": who, "method": "GET", "path": p, "code": code, "bytes": 100}
NORMAL = [e(f"c{i}", f"/invoices/{i * 37 + k * 911}", t=i) for i in range(30) for k in range(3)]


def test_one_caller():
    assert counts.look(NORMAL) == []
    r = counts.look(NORMAL + [e("c7", f"/invoices/{i}", t=100 + i) for i in range(1, 200)]); assert len(r) == 1 and r[0]["who"] == "c7" and r[0]["got"] >= 199 and r[0]["row"] > 0.9
    r = counts.look(NORMAL + [e("c7", f"/invoices/{i}", 404, 100 + i) for i in range(1000, 1200)]); assert r[0]["refused"] == 200 and r[0]["got"] == 3


def test_many_callers_one_row():
    r = counts.look([e(f"10.0.{i // 200}.{i % 200}", f"/v1/customer/{5000 + i}", t=i) for i in range(400)]); assert [x["kind"] for x in r] == ["many callers, one row"] and r[0]["got"] == 400
    assert counts.look([e(f"10.0.0.{i}", f"/v1/customer/{(i * 7919) % 100000}", t=i) for i in range(200)]) == []  # many honest visitors


def test_door_names_and_formats(tmp_path):
    assert counts.door("/a/12/file?page=3&id=9") == ("/a/{n}/file?id={n}&page=*", "12") and counts.door("/a/6f1c0a7d-93be-4d52-8e4a-1b7f25c9d083")[0] == "/a/{n}" and counts.door("/about")[1] is None
    f = tmp_path / "a.log"; f.write_text('1.2.3.4 - anna [28/Dec/2026:10:00:00 +0000] "GET /invoices/5 HTTP/1.1" 200 12 "-" "x"\n{"time":"1","sub":"bob","uri":"/invoices/6","status":404}\nrubbish\n')
    assert [(x["who"], x["code"]) for x in counts.read(f)] == [("anna", 200), ("bob", 404)]


def test_small_parts_of_the_tester():
    assert two.fill({"ids": ["{id}"], "x": "n-{id}"}, {"id": 5}) == {"ids": [5], "x": "n-5"} and not two.full(200, b"[]") and not two.full(404, b"no") and two.full(200, b"[1]")


@pytest.mark.parametrize("name,event,want", [("api_trap_number_is_asked.yml", {"cs-uri-stem": "/invoices/218863"}, True), ("api_trap_number_is_asked.yml", {"cs-uri-stem": "/invoices/218863/file"}, True), ("api_trap_number_is_asked.yml", {"cs-uri-stem": "/invoices/2188631"}, False),
    ("api_old_door_still_answers.yml", {"cs-uri-stem": "/api/v1/customer/7", "sc-status": 200}, True), ("api_old_door_still_answers.yml", {"cs-uri-stem": "/api/v1/customer/7", "sc-status": 410}, False), ("api_old_door_still_answers.yml", {"cs-uri-stem": "/api/v3/customer/7", "sc-status": 200}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_lab():
    if not lab.base.tool("initdb"): pytest.skip("needs PostgreSQL")
    R, wrong, right = lab.run(); got = lambda k: [[x[0] for x in r[k].values()] for r in R]; A, Z = [196] * 6, [0] * 6
    assert got("count") == [A, [0, 0, 0, 196, 0, 0], [0] + [196] * 5, Z, A, Z] and got("known") == [A, A, [0] + [196] * 5, Z, A, Z]
    assert all(x[1] == 4 for r in R for x in r["known"].values()) and (wrong, right) == (4, 0)
    assert all((s != "closed") == bool(n[0]) for r in R for s, n in zip(r["test"].values(), r["known"].values()))  # the small test finds each open door
