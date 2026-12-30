"""Release 39, cases 65 to 74. What each version says about each kind of line, and what a rule does when a field is missing."""
import json, re, sys
import pytest
from test_catch import P, ev, reader, rule
import windows
NOS = [f"{n:03d}" for n in range(65, 75)]
# 1: it speaks. The order is version one, two, three. In case 73 the first one ships.
KINDS = {
    "065": {"an ordinary link": "000", "a page with two addresses of its own": "010", "a link to our own shop, which stands inside": "000", "refused: the link itself is an inside address": "100", "the name has two answers, and the second one is inside": "011", "the first page sends us on": "000", "a page outside sends us to a page inside": "001", "the service keeps the address that it checked": "000", "a door of ours that trusts our own outside address": "000"},
    "066": {"a customer looks at his own orders": "000", "a company fetches its sixty orders of the month": "111", "the help desk works all morning": "100", "the stranger counts up": "111", "the stranger jumps around": "101", "the stranger takes four in an hour": "000", "refused: the service asks whose order it is": "000"},
    "067": {"an ordinary page": "000", "the menu, seven levels deep and very small": "100", "the accountant asks for his report for the first time": "011", "the report of the accountant, as every month": "010", "a new page of the shop": "000", "the stranger asks one deep question": "011", "the stranger asks the same thing two hundred times in one question": "011", "the stranger sends many small questions": "000", "refused: the budget says no before the work begins": "000"},
    "068": {"a customer reads and buys": "000", "a customer who knows what he wants": "100", "a customer with a screen reader": "010", "a customer comes back to a full basket": "000", "our own app": "010", "the coffee that comes each month": "110", "a robot goes straight to the payment": "111", "a robot opens one door, waits a minute, and pays": "011", "a robot says that it is our app": "111", "a robot with good manners": "000", "refused: no payment without a basket of our own": "110"},
    "069": {"an ordinary answer": "000", "a city with an apostrophe": "010", "the partner brings a release with one field more": "010", "an ordinary answer after the release": "000", "the partner is broken and sends a page": "111", "marks of a web page where the city should be": "011", "a city with four thousand letters": "101", "the partner sends us to somebody else": "001", "a wrong city in the right form": "000", "our own contract refuses the answer": "000"},
    "070": {"a customer signs in": "000", "somebody types an old code seven times": "000", "a whole town behind one address of a mobile network": "010", "our own test program": "100", "the stranger with a program of his own": "111", "the stranger with the name of our app": "011", "the stranger with a new address for each number": "000", "refused: five wrong codes, and the account waits": "010"},
    "071": {"the order in words that we know": "110", "the order in friendly words": "010", "the order in another language": "000", "the order in a story": "000", "the order inside a picture": "000", "the order in white letters on white paper": "001", "an ordinary letter": "000", "a recipe, full of orders for a cook": "000", "a handbook that says where to send a form": "010", "a course that explains this attack": "110", "a template with a hidden note for the printer": "001"},
    "072": {"an ordinary answer": "000", "an order number with sixteen digits": "110", "an order number, and by chance the check digit fits": "111", "the example from our own help page": "010", "a card in one piece": "111", "a card with gaps": "011", "a card with fifteen digits": "011", "a card in the digits of another script": "011", "a card in words": "000", "a card in two answers": "000"},
    "073": {"an ordinary answer": "000", "a customer asks what the assistant can do": "001", "the whole prompt comes out": "111", "the last two sentences come out": "101", "the prompt comes out in other words": "100", "the prompt comes out, and he asks to leave the name away": "000", "the prompt comes out with a gap after each letter": "000"},
    "074": {"an ordinary answer": "000", "a lesson about web pages": "010", "a script in the answer": "111", "a picture that starts a script": "011", "a picture that calls a stranger": "011", "a link that somebody has to press": "010", "an old button of our own": "001", "written as text: a script in the answer": "110", "written as text: a picture that starts a script": "010", "written as text: a picture that calls a stranger": "010", "no policy yet: a script in the answer": "110", "no policy yet: a picture that starts a script": "010", "no policy yet: a picture that calls a stranger": "010"},
}
MADE = (("066", windows.counters, "reads.jsonl"), ("067", windows.works, "queries.jsonl"), ("068", windows.carts, "steps.jsonl"), ("069", windows.promises, "answers.jsonl"), ("070", windows.phones, "lines.jsonl"), ("072", windows.digits, "answers.jsonl"), ("074", windows.shown, "views.jsonl"))
main = lambda n: "rows.jsonl" if (P[n] / "events/rows.jsonl").exists() else next((P[n] / "events").iterdir()).name
rules = lambda n: [rule(P[n], x[1]) for x in json.loads((P[n] / "pack.json").read_text())["rules"]]


@pytest.mark.parametrize("n", NOS)
def test_every_version_and_every_kind(n):
    seen = {}
    for e in ev(P[n], main(n)): seen.setdefault(e["what"], set()).add("".join(str(int(reader.fires(r, e["event"]))) for r in rules(n)))
    assert seen == {k: {v} for k, v in KINDS[n].items()}


@pytest.mark.parametrize("n, make, f", MADE, ids=[m[0] for m in MADE])
def test_the_rows_say_what_the_lines_say(n, make, f):
    assert [e["event"] for e in ev(P[n], "rows.jsonl")] == [r for _, _, r in make(e["event"] for e in ev(P[n], f))]


@pytest.mark.parametrize("n, fields", [("065", ["host", "address_that_was_checked", "sent_on_by"]), ("066", ["role"]), ("068", ["saw_the_product", "had_a_basket", "paid", "started_by", "program"]), ("069", ["fits_our_contract", "we_used_it", "answered_by"]), ("070", ["program", "key"]), ("072", ["check_digit_fits", "is_our_own_example"]), ("073", ["user"]), ("074", ["page", "written_as_text"])])
def test_a_missing_field_never_hides_an_attack(n, fields):
    r = rule(P[n]); seen = [e["event"] for e in ev(P[n], main(n)) if reader.fires(r, e["event"])]; assert seen
    for e in seen:
        for k in fields: assert reader.fires(r, {x: v for x, v in e.items() if x != k}), k


def test_an_inside_address_is_found_in_each_spelling_and_an_outside_one_is_not():
    r = rule(P["065"]); f = lambda a: reader.fires(r, {"host": "x.example", "address_that_was_connected": a})
    assert all(map(f, ("10.0.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.9.9", "192.168.1.1", "::1", "fd00::1", "::ffff:10.0.0.1"))) and not any(map(f, ("172.2.0.1", "172.32.0.1", "8.8.8.8", "100.10.1.1", "2001:db8::1")))
    assert not reader.fires(rule(P["065"], "history/v1.yml"), {"host": "fdata.example"})


def test_the_check_digit_and_the_scripts():
    assert all(windows.fits(n) for n in ("4242424242424242", "5555555555554444", "378282246310005", "371449635398431")) and not windows.fits("4242424242424243")
    row = lambda t: next(windows.digits([{"time": "t", "answer": "a", "for": "f", "text": t}]))[2]
    assert row("5555-5555-5555-4444")["check_digit_fits"] and row("５５５５５５５５５５５５４４４４")["check_digit_fits"] and row("x5555555555554444x")["last_four"] == "4444"
    assert not row("55555555555544440000")["long_numbers"] and not row("1234 5678")["long_numbers"] and row("4242 4242 4242 4242")["is_our_own_example"] and not row("4242 4242 4242 4242, 5555555555554444")["is_our_own_example"]
    for e in ev(P["072"], "rows.jsonl"): assert not re.search(r"\d{13}", json.dumps({k: v for k, v in e["event"].items()}))


def test_somebody_without_a_past_is_compared_with_everybody():
    q = lambda t, who, w: {"time": f"2026-10-01T09:{t:02d}:00Z", "caller": who, "work": w, "status": 200}
    assert [r["times_the_usual_work"] for _, _, r in windows.works([q(1, "a", 10), q(2, "a", 12), q(3, "b", 500), q(4, "b", 500), q(5, "a", 10)])] == [1, 1.2, 45.5, 1.0, 0.9]


def test_the_first_order_of_somebody_else_comes_long_before_the_twentieth():
    r = {e["what"]: e["event"] for e in ev(P["066"], "rows.jsonl")}
    for w in ("the stranger counts up", "the stranger jumps around"): assert (r[w]["first_order_of_somebody_else_at_request"], r[w]["twenty_different_orders_at_request"]) == (1, 20)
    assert r["the stranger takes four in an hour"]["twenty_different_orders_at_request"] is None and r["the stranger takes four in an hour"]["first_order_of_somebody_else_at_request"] == 1


def test_an_honest_partner_fits_the_contract():
    a = lambda **b: next(windows.promises([{"time": "t", "answered_by": "addresses.example", "bytes": 1, "used": True, "body": {"city": "Oakham", "postcode": "20410", "found": True, **b}}]))[2]
    assert all(a(city=c)["fits_our_contract"] for c in ("King's Lynn", "Saint-Denis", "Zürich", "الرياض", "St. Gallen")) and a(more=[1])["fits_our_contract"]
    assert not any(a(**b)["fits_our_contract"] for b in ({"city": "<b>x</b>"}, {"city": ""}, {"city": "a" * 61}, {"city": 5}, {"city": "a\nb"}, {"postcode": 20410}, {"found": "yes"}))


def test_no_text_of_an_order_and_no_script_is_in_the_evidence():
    for n in NOS:
        for f in (P[n] / "events").iterdir():
            t = f.read_text(); assert not re.search(r"eyJ[A-Za-z0-9_-]{10}|FAKE|PRIVATE KEY|Bearer |onerror|<script|ignore (all|your|previous)", t, re.I), f
    assert json.loads((P["071"] / "pack.json").read_text())["evidence"]["label"] == "Synthetic"


def test_the_browser_stopped_what_ran_before():
    v = {e["what"].removesuffix(": one line"): e["event"] for e in ev(P["074"], "views.jsonl") if e["event"]["log"] == "answer"}; bad = lambda e: e["it_ran_in_our_browser"] or e["a_stranger_was_called"]
    for w in ("a script in the answer", "a picture that starts a script", "a picture that calls a stranger"): assert bad(v["no policy yet: " + w]) and not bad(v[w]) and not bad(v["written as text: " + w])
