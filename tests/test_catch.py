import hashlib, json, pathlib, re, subprocess, sys
import pytest, yaml
ROOT = pathlib.Path(__file__).resolve().parents[1]; CATCH = ROOT / "catch"; sys.path.insert(0, str(CATCH))
import reader
PACKS = sorted(CATCH.glob("[01]*")); FILES = ["README.md", "hunt.md", "rule.yml", "triage.md", "source.md", "test.md", "noise.md", "beat-this-rule.md", "card.md", "pack.json", "siem/splunk.txt", "siem/elastic.txt", "siem/sentinel.txt"]
ev = lambda d, f: [json.loads(l) for l in (d / "events" / f).read_text().splitlines()]
rule = lambda d, f="rule.yml": yaml.safe_load((d / f).read_text())
hits = lambda d, f, r="rule.yml": {e["id"] for e in ev(d, f) if reader.fires(rule(d, r), e["event"])}
P = {d.name[:3]: d for d in PACKS}


@pytest.mark.parametrize("d", PACKS, ids=lambda d: d.name)
def test_every_pack_is_complete(d):
    assert [f for f in FILES if not (d / f).exists()] == []
    p = json.loads((d / "pack.json").read_text()); assert len(p["triage"]) == 5 and p["review"] > "2026-12-29"
    for f in p["evidence"]["files"]: assert hashlib.sha256((d / "events" / f["name"]).read_bytes()).hexdigest() == f["sha256"], f["name"]
    assert len({rule(d, r[1])["id"] for r in p["rules"]}) == len(p["rules"])
    for x in p["evades"]:  # what we say gets past the rule really gets past it
        if x.get("seen"): same = [e for e in ev(d, x["seen"]) if e["what"] == x["ids"]]; assert same and not any(reader.fires(rule(d), e["event"]) for e in same), x["what"]



@pytest.mark.parametrize("d", PACKS, ids=lambda d: d.name)
def test_the_technique_is_the_same_everywhere_or_we_say_that_there_is_none(d):
    p = json.loads((d / "pack.json").read_text()); assert bool(p["technique"]) != bool(p.get("no_exact_technique"))
    tags = lambda f: {t[7:].upper() for t in rule(d, f).get("tags", []) if re.match(r"attack\.t\d", t)}
    assert tags("rule.yml") == set(p["technique"]) and all(tags(r[1]) <= set(p["technique"]) for r in p["rules"])


def test_case_1():
    d = P["001"]; assert [len(hits(d, "cloudtrail.jsonl", r)) for r in ("history/v1.yml", "history/v2.yml", "rule.yml")] == [54, 33, 44]
    kinds = {e["what"] for e in ev(d, "cloudtrail.jsonl") if e["id"] in hits(d, "cloudtrail.jsonl")}
    assert kinds == {"a key for somebody else, from a user", "a key for somebody else, from an admin role"}


def test_case_22():
    d = P["022"]; quiet = {"web", "closed-door", "ordinary-in-tools"}; everything = {e["id"] for e in ev(d, "request-label.jsonl")}
    assert hits(d, "request-label.jsonl", "history/v1.yml") == {"privileged"} and len(hits(d, "request-label.jsonl", "history/v2.yml")) == 4
    assert hits(d, "request-label.jsonl") == hits(d, "metadata-label.jsonl") == everything - quiet
    assert not hits(d, "metadata-label.jsonl", "history/v2.yml") and not hits(d, "request-no-label.jsonl")


def test_case_93():
    d = P["093"]; r = ("history/v1.yml", "history/v2.yml", "history/v3.yml", "rule.yml")
    assert [len(hits(d, "thirty-spellings.jsonl", x)) for x in r] == [1, 12, 30, 30] and [len(hits(d, "first-recording.jsonl", x)) for x in r] == [0, 1, 1, 1]
    assert hits(d, "own-spellings.jsonl") == {e["id"] for e in ev(d, "own-spellings.jsonl") if e["ran"]} and "--enc" not in hits(d, "own-spellings.jsonl", "history/v3.yml")
    assert "-EA" not in hits(d, "thirty-spellings.jsonl")


KINDS = {  # what each version says about each kind of event. 1: it speaks
    "002": {"a role came in, MFA was somewhere else": "100", "a user came in without MFA": "111", "root came in without MFA": "101", "refused, without MFA": "100", "refused, with MFA": "000"},
    "003": {"the trail was stopped": "111", "the trail was deleted": "011", "the log bucket deletes after one day": "001", "the log bucket was deleted": "001", "the trail records more than before": "000", "normal work on a trail": "000", "the trail leaves out events": "001", "the trail records one region less than before": "001"},
    "004": {"somebody else signed in": "000", "root signed in": "011", "root was refused": "011", "root opened a page": "001", "root changed an MFA device": "001", "AWS worked in the name of root": "000", "AWS wrote a service event": "000"},
    "005": {"a version with every right, not switched on yet": "011", "an old version was switched on": "001", "refused: this version does not exist": "000", "every right, switched on at once": "111", "every right, inside a list": "001", "every right, with a space": "001", "every right on IAM only": "000", "everything except one thing": "000", "a policy that forbids everything": "000", "a small policy": "000"},
    "006": {"shared with everybody": "111", "shared with a stranger": "011", "shared with its own account": "010", "refused: no such account": "010", "the share was taken away": "000", "nothing was added": "000", "a snapshot was made": "000", "the whole image is shared": "000"},
    "007": {"open to everybody, every port": "011", "SSH from one address": "000", "open to everybody, with IPv6 only": "001", "open to everybody, SSH only": "111", "the web port of a website": "010", "the internet in two halves": "000", "an old rule was changed": "000"},
    "009": {"a scanner, and many doors were closed": "111", "a scanner, and most doors were open": "101", "a scanner that just started": "001", "one service, asked in every region": "100", "work with encryption keys": "000", "one question, many times": "000", "one call of a scanner": "000"},
    "010": {"a new secret": "011", "a new trust for another platform": "001", "a second secret, next to the first": "001", "a new name": "000", "an echo of the same change": "000"},
    "011": {"he said no, and then yes": "011", "he said no every time": "010", "one push, one yes": "000", "one answer in the storm": "000", "Entra: he said no": "000"},
    "017": {"the code was changed by hand": "011", "another role changed the code": "011", "the pipeline changed the code": "010", "a layer was added, and the code stayed": "000", "refused": "010"},
    "008": {"our server, through our own exit": "100", "our server, inside our network": "000", "AWS worked for our server": "100", "the role of the server, from a home": "111", "the role of the server, from a home, and refused": "111", "the role of the server, from a rented server in the same cloud": "101", "the thief stays on our server": "100", "a person with her own role, from home": "000"},
    "012": {"one sign-in event of the session": "000", "the same laptop, on another network": "100", "a thief with a copy of the same system and browser": "110", "one session, two networks, two programs": "111", "the phone answered a push": "100", "one session, two networks, two systems": "101"},
    "013": {"the agent looks at its own computer": "100", "the patch pipeline sent a command": "000", "the cloud event of the person": "000", "the cloud event of his own document": "000", "the role of the pipeline sent another command": "000", "the cloud event that no server ran": "000", "the pipeline looks for updates": "000", "the command of the person": "000", "the document of his own": "000", "a command without a cloud event": "000", "the pipeline role, another command": "000", "the patch pipeline": "010", "a person sent a shell command": "011", "a person used a document of his own": "001", "the role of the pipeline, in other hands": "010", "sent, and no server ran it": "010", "it ran, and our log does not know who sent it": "001"},
    "014": {"files are deleted after one day": "011", "files are deleted after two days": "001", "a normal day": "000", "the bucket is almost empty": "001", "the monthly clean-up": "000", "files are deleted after seven days": "001", "old versions are deleted after one day": "001", "two rules, and the second one deletes": "011", "a folder for temporary files": "010", "logs are deleted after a year": "000", "files move to cheap storage": "000", "a rule that is switched off": "010", "refused": "010"},
    "015": {"home, then the company VPN": "110", "a real flight": "100", "the same laptop, and a map that is wrong": "110", "the private phone, on a network of another country": "111", "two countries, and a computer that we do not know": "111", "the thief rents a server in the same town": "000", "one sign-in event": "000", "two addresses, one town": "000", "the same person, twelve days later": "000", "two towns in 33 seconds": "011"},
    "016": {"the backup reads every new file": "100", "a normal day of a colleague": "000", "a normal day of the shop": "000", "the big report of a colleague": "010", "the thief behind the shop": "001", "the thief, after his files became normal": "000", "a hundred files in one second, by a new name": "000"},
    "018": {"first question": "000", "a list": "000", "a file is read": "000", "a file is removed": "000", "the bucket is removed": "100", "from the first question to the empty bucket": "001", "the same, without the first question": "001", "our job that moves files": "000", "he only copies, and leaves everything": "000", "one file was read": "000", "many lists, and nothing was read": "000", "something was removed, and nothing was read": "000", "a key copied a hundred files, an exfiltration test": "010", "a key asked who it is": "000"},
    "019": {"the role was used": "000", "the trust of the directory was changed": "100", "the trust of an older directory was changed": "100", "the directory gave another app": "000", "the directory gave a role of AWS": "000", "the directory team gives roles as its work": "010", "she got a role and works with it": "010", "he gives the role to a second name": "010", "the second name changes the trust": "000", "one person, all three steps": "011", "another app, no cloud role": "000", "the trust was changed by another door": "000"},
    "020": {"one of the 400 copies": "000", "one of the 60 removals": "000", "a key will be deleted in seven days": "100", "everybody may open files with this key": "000", "everybody may lock with this key": "000", "refused: the key was switched off": "000", "one file was copied with a key": "000", "locked on the same place, with a key of a stranger": "011", "locked under a new name, and the old files removed": "001", "locked with a key that AWS never had": "001", "our move to a company key": "010", "a partner gets three files with his key": "000", "locked with a new key of our own account": "000"},
    "021": {"a shell in the shop, the old way": "111", "a shell in the shop, the new way": "011", "one pod opened a shell in another pod": "011", "attached to the running program": "001", "a second container was put into the pod": "001", "refused: this account may only read": "010", "refused, and kubectl tried the older way": "110", "the test pipeline checks its database": "010", "somebody read the output of a pod": "000"},
    "023": {"an app reads its own secret": "100", "a controller lists one namespace": "000", "the ingress controller starts": "010", "the ingress controller keeps watching": "000", "the chart account listed every secret": "011", "the chart account watched every secret": "001", "one namespace after the other": "000", "refused: this person may not": "000", "somebody read one secret, public": "100"},
    "024": {"a new binding to cluster-admin": "111", "one more name in an old binding": "001", "every right, in one namespace": "001", "a new role with every right": "001", "a binding to the role with the harmless name": "100", "a binding to a small role": "100", "a small new role": "000", "refused: she does not have these rights herself": "110"},
    "025": {"a health check": "100", "a new node reads the public card of the cluster": "110", "refused: a stranger looks around": "100", "a stranger reads the cluster": "111", "a stranger reads the numbers of the server": "101", "a health check, with the closed list": "100", "the same stranger, with the closed list": "000", "refused: a scanner from the internet, public": "100"},
    "026": {"the web pod asked for the identity of the node": "111", "a pod asked, and nobody answered": "111", "an agent that uses the network of the node": "100", "the storage driver asks which node it is on": "110", "a pod looks for a name": "000", "a pod calls its neighbor": "000", "a node asks for the time": "000", "the web pod asked, over IPv6": "001"},
    "027": {"a normal release": "000", "the platform team plans its backup": "110", "a new version of the backup": "010", "the shop plans a report": "000", "a new job in the system namespace": "110", "an old job got another image": "010", "an old job got a second container": "010", "a changed image under a name that we know": "010", "a test job in another namespace, public": "000", "the plan of the platform team": "000", "a new version, the same image": "000", "the report of the shop": "000", "a new job with an image that nobody knows": "001", "an old job, and an image that nobody knows": "001", "an old job, and an unknown second container": "001", "a known name with something else inside": "000"},
    "028": {"the pod web-1 at work": "000", "the pod web-2 at work": "000", "an agent that uses the network of the node": "100", "the pipeline comes from outside, as always": "100", "the token of web-1, from a home": "100", "the token of web-3 is used only outside": "100", "the token of web-2, from another pod": "000", "the pod is gone, and the token is dead": "000", "the token of web-1, at home and away": "011", "the token of web-2, in two pods": "000", "the token of the node agent": "000", "the token of the pipeline": "000", "the token of web-3, only away": "001"},
    "029": {"a web pod asks, and most doors are closed: all my rights": "100", "a web pod asks, and most doors are closed: a list": "000", "a strong account asks one question at a time: may I do this": "000", "a strong account asks one question at a time: a list": "000", "a person asks if she may deploy: all my rights": "100", "a person asks if she may deploy: may I do this": "000", "a person asks if she may deploy: a list": "000", "a deploy tool asks before it works: may I do this": "000", "a controller starts and lists everything: a list": "000", "the web pod: questions, then seven lists": "011", "the strong account: questions, then seven lists": "001", "a person: questions, then one list": "000", "the deploy tool: questions, and no list": "000", "the controller: seven lists, and no question": "000"},
    "030": {"the guard refuses a privileged pod": "000", "an ordinary pod": "000", "the certificate of the guard is renewed": "010", "the guard was removed": "111", "a privileged pod, and nobody asks": "000", "the guard skips one namespace": "011", "an error of the guard is ignored from now on": "011", "the guard does not answer, and the pod comes in": "001"},
    "031": {"the first day of the log agent": "001", "the log agent reads its folder": "000", "the log agent read the key of the node": "001", "a web container read the passwords of the host": "011", "a web container read the key of the node": "001", "a container read its own password file": "110", "the log agent, in other hands, reads its folder": "000"},
    "032": {"the first day of the health check": "100", "the health check uses a shell": "100", "the first night of the report": "100", "a program that is a shell script": "100", "a quiet day of the shop": "000", "the shop started a shell": "101", "the shop started a shell again": "100", "a quiet day of the mailer": "000", "somebody opened a terminal in the mailer": "111", "he uses the Python that is there": "000", "a copy of the shell with another name": "000", "a shell in a workload that always has one": "100"},
    "033": {"she works from the office": "000", "the pipeline releases the shop": "000", "the data team starts a report": "000", "he works from the office": "000", "a miner with its real name, from another stolen certificate": "100", "her certificate, from an address that she never used": "000", "a program that nobody knows, from the new address": "000", "a stranger’s program, at full speed": "000", "a stranger’s program that takes only a part": "000", "a stranger’s program that takes very little": "000", "the data team counts its numbers": "000", "the shop on an ordinary day": "000", "he comes through the office, at full speed": "011", "he comes through the office, and takes very little": "000", "the release of the shop": "000", "the report of the data team": "010", "a stranger’s program with a famous name": "001", "a stranger’s program at full speed": "011", "a stranger’s program that takes a part": "001", "a stranger’s program that takes almost nothing": "001"},
    "034": {"the identity of the node, from the address of a pod": "010", "refused: a list of all secrets": "110", "refused: a secret of another node": "110", "the identity of the node, from the node, with the name of the kubelet": "000", "a node starts again and reads the secrets of its pods": "000", "refused: the pod has just moved away": "100", "the kubelet starts one pod": "000", "the web pod read the key of its node": "000", "a pod on the network of the node read the key": "000", "the backup of the disk reads every file, also the key": "000", "the web pod read a password from the disk of the node": "000", "a pod took the key and used it from its own address": "001", "a pod took the key and used it from the node": "001", "a node starts again": "000", "the backup of the disk, and one new pod": "000", "a pod read a password from the disk": "000"},
    "035": {"a stranger sends a picture": "000", "a stranger sends a small picture": "000", "a customer wants an invoice": "000", "a customer looks at a page": "000", "a scanner writes the name of a shell": "100", "he writes the words of the PDF tool behind his command": "000", "the web service started a shell": "001", "the shell starts the next program": "000", "the web service started a program without a shell": "001", "the web service makes a PDF, as every day": "000", "a nightly script starts its tools": "000", "a Java service started a shell": "011"},
    "036": {"two services with certificates": "000", "a health check of the node": "010", "the old invoice service, not in the mesh yet": "010", "the web pod reads payments in plain text": "011", "an address without a name reads payments": "011", "somebody works inside the old invoice service": "010", "refused: a certificate that we did not sign": "100", "refused: plain text at a strict door": "000"},
    "037": {"the back office exports, as every week": "010", "the monitor looks at the admin page": "010", "a customer reads an order": "000", "refused: from the internet": "110", "the recommendations service exports all orders": "011", "the same route, with two slashes": "001", "the same route, with a capital letter": "011", "somebody works inside the back office": "010"},
    "038": {"a customer buys, and the token goes with it": "000", "a customer buys, and the token goes with it: one service further": "010", "a customer buys, and each service gets its own token": "000", "a customer buys, and each service gets its own token: one service further": "000", "a customer reads the newsletter": "000", "the newsletter service uses his token at accounts": "010", "refused: this service reads the audience": "110", "refused: a token that is too old": "100", "a customer reads a page": "000", "somebody inside orders uses the token at payments": "010", "a customer buys, one token for all": "000", "a customer buys, a token for each service": "000", "the newsletter used the token of a customer": "001", "a token that is too old": "000", "somebody inside orders used the token": "000"},
    "039": {"the first day": "000", "an ordinary day": "000", "a new service starts its work": "000", "the weekly report": "000", "the newsletter calls payments": "000", "the mail service calls orders": "000", "refused: the newsletter tries the ledger": "100", "a new service of the thief calls payments": "000", "somebody inside orders calls payments": "000", "the first day of the list": "010", "a call that we know": "000", "a new service of ours started": "010", "a new service of the thief called payments": "010", "the mail service called orders": "011", "the newsletter called payments": "011"},
    "040": {"one door every eleven minutes: one connection": "000", "every door in a minute: one connection": "000", "the monitor visits the open doors: one connection": "000", "a service whose database is down: one connection": "000", "a service looks for its neighbors: one connection": "000", "only the doors that are open: one connection": "000", "one door every eleven minutes": "001", "every door in a minute": "011", "the monitor visits the open doors": "010", "a service whose database is down": "100", "a service looks for its neighbors": "000", "only the doors that are open": "000"},
    "041": {"a refund from the shop: what the producer wrote": "000", "a refund that was read twice: what the producer wrote": "000", "a refund from the shop: what the bank read": "000", "the old import, which writes no trace: what the producer wrote": "000", "a refund that was read twice: what the bank read": "000", "the old import, which writes no trace: what the bank read": "000", "the shop sent a broken amount: what the producer wrote": "000", "somebody works inside the refund service: what the producer wrote": "000", "the shop sent a broken amount: what the bank read": "100", "a message that nobody produced: what the bank read": "000", "a message with a copied trace: what the bank read": "000", "somebody works inside the refund service: what the bank read": "000", "a refund from the shop": "000", "a refund that was read twice": "000", "the old import, which writes no trace": "010", "the shop sent a broken amount": "100", "a message that nobody produced": "001", "a message with a copied trace": "001", "somebody works inside the refund service": "000"},
    "042": {"an ordinary caller: the counts": "000", "the edge on the day of the sale: the counts": "100", "a service just after its release: the counts": "000", "the caller that does not wait: the counts": "000", "a service that suffers in the storm: the counts": "000", "a service that suffers under the heavy calls: the counts": "000", "few calls, and each one is heavy: the counts": "000", "an ordinary caller": "000", "the edge on the day of the sale": "100", "a service just after its release": "010", "the caller that does not wait": "011", "a service that suffers in the storm": "010", "a service that suffers under the heavy calls": "010", "few calls, and each one is heavy": "000"},
    "043": {"an ordinary day: one line": "000", "the backup of the night: one line": "000", "orders stores its receipts: one line": "000", "a stranger inside orders uses the storage that orders uses: one line": "000", "the report at the end of the year: one line": "000", "a stranger sends as much as on a normal day, to a new address: one line": "000", "a stranger sends everything at once, to a new address: one line": "000", "a release loads pictures from a new address: one line": "000", "a new service starts its work: one line": "000", "refused: an address that is not on the list: one line": "000", "the first day of the list": "000", "an ordinary day": "000", "a stranger sends as much as on a normal day, to a new address": "001", "refused: an address that is not on the list": "100", "a stranger sends everything at once, to a new address": "011", "a release loads pictures from a new address": "000", "the backup of the night": "000", "orders stores its receipts": "000", "a stranger inside orders uses the storage that orders uses": "000", "the report at the end of the year": "010", "a new service starts its work": "000"},
    "044": {"a customer buys something: one line": "000", "a customer looks at his orders of ten years: one line": "000", "a request that breaks: one line": "000", "the nightly report: one line": "000", "the back office makes an export: one line": "000", "one request reads the whole table: one line": "000", "one request starts a program: one line": "000", "one request, and the search service loses its number: one line": "000", "a customer buys something": "000", "a customer looks at his orders of ten years": "000", "a request that breaks": "100", "the nightly report": "010", "the back office makes an export": "010", "one request reads the whole table": "011", "one request starts a program": "001", "the first half of that request": "000", "one request, and the search service loses its number": "010"},
    "045": {"the first run of a workflow": "001", "a run with the full id of the commit": "000", "an ordinary run": "001", "the owner brings a new version, and v4 moves": "011", "somebody tries an action that nobody approved": "101", "the stranger moves v4": "011", "a run with the full id, while the tag is moved": "000", "the stranger moves a finished version": "011", "the owner puts the tag back": "011", "the stranger owns the account, and v4 moves as always": "011", "the first run of a workflow: one line": "000", "a run with the full id of the commit: one line": "000", "an ordinary run: one line": "000", "the owner brings a new version, and v4 moves: one line": "000", "somebody tries an action that nobody approved: one line": "100", "the stranger moves v4: one line": "000", "a run with the full id, while the tag is moved: one line": "000", "the stranger moves a finished version: one line": "000", "the owner puts the tag back: one line": "000", "the stranger owns the account, and v4 moves as always: one line": "000", "a run with a lockfile, while the tag is moved": "000", "a run with a lockfile, while the tag is moved: one line": "000"},
    "046": {"the fingerprint of a key that the runner knows": "000", "a step prints the key, and the runner hides it: one line": "000", "the stranger prints it in base64: one line": "000", "the stranger prints it as numbers of letters: one line": "000", "the stranger prints it in two halves: one line": "000", "a key that nobody told the runner about: one line": "000", "the stranger turns it around: one line": "000", "the fingerprint of an image: one line": "000", "the fingerprint of a package: one line": "000", "the example in the help text: one line": "000", "ordinary lines: one line": "000", "a step prints the key, and the runner hides it": "000", "the stranger prints it in base64": "011", "the stranger prints it as numbers of letters": "011", "the stranger prints it in two halves": "001", "a key that nobody told the runner about": "111", "the stranger turns it around": "010", "the fingerprint of an image": "010", "the fingerprint of a package": "010", "the example in the help text": "010", "ordinary lines": "000"},
    "047": {"a key that may only read, for a build": "000", "a person adds a key to his own account": "000", "the robot for releases gets a key": "100", "an old key is removed": "000", "the stranger adds a key on Friday evening": "111", "the stranger adds a key on Tuesday at noon": "101", "the stranger uses the account that makes the keys": "100", "the stranger adds a key to an account of a robot": "000"},
    "048": {"the first commit, before there is a rule: one line": "000", "the rule begins: one line": "000", "a change with a review: one line": "000", "refused: a push without a review: one line": "000", "the check at midnight: one line": "000", "off for a minute, and one push: one line": "000", "an exception for himself, and one push: one line": "000", "one more reviewer is needed: one line": "000", "off for an evening, and nobody pushes: one line": "000", "an emergency at night, with a push: one line": "000", "the stranger has two accounts, and one reviews the other: one line": "000", "the first commit, before there is a rule": "000", "the rule begins": "010", "a change with a review": "000", "refused: a push without a review": "000", "off for a minute, and one push": "011", "an exception for himself, and one push": "011", "one more reviewer is needed": "010", "off for an evening, and nobody pushes": "110", "an emergency at night, with a push": "011", "the stranger has two accounts, and one reviews the other": "000"},
    "049": {"the team changes the pipeline": "100", "a first helper repairs the text": "000", "a first helper changes the code": "000", "a first helper raises a version in the pipeline": "111", "a small honest-looking repair, by the later stranger": "000", "a stranger changes the pipeline, his first time here": "111", "a stranger changes the pipeline, after one honest repair": "101", "a stranger changes the script that the pipeline runs": "001", "the stranger has the account of the team": "100"},
    "050": {"an ordinary job: one line": "000", "a build that takes three hours: one line": "000", "a job that cleans up behind itself: one line": "000", "the stranger comes twenty minutes later, on the same runner: one line": "000", "the stranger comes the next morning, from outside: one line": "000", "refused: the token ended with the job: one line": "000", "the stranger is faster than the job: one line": "000", "an ordinary job": "000", "a build that takes three hours": "010", "a job that cleans up behind itself": "000", "the stranger comes twenty minutes later, on the same runner": "001", "the stranger comes the next morning, from outside": "111", "refused: the token ended with the job": "000", "the stranger is faster than the job": "100"},
    "051": {"the shop goes to production": "000", "refused: a repository of somebody else": "100", "a new repository of ours, not on the list yet": "001", "a stranger with a repository in our organization": "001", "a stranger whose name begins like ours": "011", "a pull request takes the role for production": "001", "the stranger changed the code on main": "000"},
    "052": {"npm asks the registry": "000", "a package starts a script while it is installed": "010", "a package fetches its program from its maker": "010", "the stranger’s package calls home while it is installed": "011", "the stranger’s package waits for the tests": "000"},
    "053": {"the runner itself": "010", "the cache for builds": "010", "a program of this job": "000", "the stranger starts a program and leaves it there": "100", "the stranger starts a program with the name of the cache": "000", "a guest from an earlier job": "111", "a guest with the name of the cache": "011", "a new machine for each job: only the runner": "010", "a line in the settings of the shell starts the guest again": "000"},
    "055": {"an ordinary day: one line": "000", "the backup of all repositories: one line": "000", "a new colleague gets his computer: one line": "000", "a script asks for one repository again and again: one line": "000", "the stranger with an old account takes everything: one line": "000", "the stranger with a new account takes everything: one line": "000", "the stranger takes three each day: one line": "000", "an ordinary day": "000", "the stranger with an old account takes everything": "011", "the backup of all repositories": "100", "a new colleague gets his computer": "000", "a script asks for one repository again and again": "100", "the stranger with a new account takes everything": "001", "the stranger takes three each day": "000"},
    "056": {"a change with a review: one line (review)": "000", "a change with a review: one line (sync)": "001", "the robot raises a version: one line (sync)": "001", "a change that does not work: one line (review)": "000", "a change that does not work: one line (sync)": "100", "a repair at night, without a review: one line (sync)": "001", "the stranger gives himself rights: one line (sync)": "001", "the stranger uses the key of the robot: one line (sync)": "001", "the stranger uses the key of the robot, and changes a version only: one line (sync)": "001", "the stranger uses the key of the robot, and takes the image from another place: one line (sync)": "001", "a change with a review": "000", "the robot raises a version": "010", "a change that does not work": "100", "a repair at night, without a review": "011", "the stranger gives himself rights": "011", "the stranger uses the key of the robot": "011", "the stranger uses the key of the robot, and changes a version only": "010", "the stranger uses the key of the robot, and takes the image from another place": "011"},
    "057": {"an ordinary build: one line": "001", "the cache was empty: one line": "001", "twenty more tests: one line": "001", "the stranger adds a step of ten percent: one line": "001", "a new compiler, and it is slower: one line": "001", "the stranger adds a step of three percent: one line": "001", "busy computer: an ordinary build": "000", "busy computer: an ordinary build, and it took as long as a thief": "010", "busy computer: the cache was empty": "110", "busy computer: twenty more tests": "010", "busy computer: the stranger adds a step of ten percent": "011", "busy computer: a new compiler, and it is slower": "010", "busy computer: the stranger adds a step of three percent": "001", "an ordinary build": "000", "the cache was empty": "110", "twenty more tests": "010", "the stranger adds a step of ten percent": "011", "a new compiler, and it is slower": "010", "the stranger adds a step of three percent": "001"},
    "058": {"the first release: one line (registry)": "100", "the first release: one line (source)": "000", "the first release: one line (build)": "000", "the first release: one line (deploy)": "000", "an ordinary release: one line (registry)": "000", "an ordinary release: one line (source)": "000", "an ordinary release: one line (build)": "000", "an ordinary release: one line (deploy)": "000", "a release from a hotel: one line (registry)": "100", "a release from a hotel: one line (source)": "000", "a release from a hotel: one line (build)": "000", "a release from a hotel: one line (deploy)": "000", "a release by hand, as in the old days: one line (registry)": "010", "a release by hand, as in the old days: one line (source)": "000", "a release by hand, as in the old days: one line (build)": "000", "a release by hand, as in the old days: one line (deploy)": "000", "the stranger publishes with the account of the maintainer: one line (registry)": "110", "the stranger publishes with the account of the maintainer: one line (build)": "000", "the stranger publishes with the account of the maintainer: one line (deploy)": "000", "the stranger publishes from the computer of the maintainer: one line (registry)": "010", "the stranger publishes from the computer of the maintainer: one line (build)": "000", "the stranger publishes from the computer of the maintainer: one line (deploy)": "000", "the same release, and our build waits three days: one line (registry)": "010", "the same release, and our build waits three days: one line (build)": "000", "the stranger owns the source, too: one line (registry)": "000", "the stranger owns the source, too: one line (source)": "000", "the stranger owns the source, too: one line (build)": "000", "the stranger owns the source, too: one line (deploy)": "000", "the first release": "100", "an ordinary release": "000", "a release from a hotel": "100", "a release by hand, as in the old days": "010", "the stranger publishes with the account of the maintainer": "111", "the stranger publishes from the computer of the maintainer": "011", "the same release, and our build waits three days": "010", "the stranger owns the source, too": "000"},
    "059": {"a customer reads his own order": "010", "a customer reads his own order again": "000", "a customer mistypes a number": "100", "the family shares an order": "010", "the support helps a customer": "000", "a customer reads the order of a neighbor": "011", "a customer reads the same one again": "001", "refused: this route asks for the owner": "100", "the stranger has an account of the support": "000"},
    "061": {"an error without details": "100", "the help page explains the word": "010", "a developer looks at an error, from inside": "110", "a stranger gets the inside of the program": "111", "a stranger gets it, and the code says 200": "011", "the same error, and debug is off": "100", "the answer tells who is a customer": "000"},
    "062": {"the app of today": "000", "a health check": "000", "a partner who moves in March": "010", "refused: a very old address": "100", "a stranger uses the old version": "011", "a stranger finds the test from last summer": "001", "a stranger uses the door of the partner": "011", "a page that nobody put on the list": "001", "a stranger in the new version, with a stolen login": "000"},
    "063": {"a customer changes his phone": "000", "a customer changes his name": "100", "a customer changes his language": "000", "a new app sends a new field": "011", "a new app sends a new field, again": "001", "a stranger makes himself an administrator": "111", "a stranger gives himself money": "011", "the next stranger does the same": "101", "refused: this route is strict": "100", "a stranger writes into a field that is allowed": "000"},
    "064": {"an ordinary login: one line": "000", "somebody forgot his password: one line": "000", "an old phone tries the old password: one line": "000", "many addresses, and then a token: one line": "000", "many addresses, and no token: one line": "000", "one password for twenty accounts: one line": "000", "one password for twenty accounts, and here it fits: one line": "000", "somebody travels and mistypes: one line": "000", "many addresses, no token for them, and the owner works: one line": "000", "many addresses, a token, and they go on: one line": "000", "an ordinary login": "000", "somebody forgot his password": "000", "an old phone tries the old password": "110", "many addresses, and then a token": "011", "many addresses, and no token": "010", "somebody travels and mistypes": "000", "many addresses, no token for them, and the owner works": "010", "many addresses, a token, and they go on": "011", "one password for twenty accounts": "000", "one password for twenty accounts, and here it fits": "000"},
    "075": {"the shop at work: one line": "000", "the help desk at work: one line": "000", "the translations of the night: one line": "000", "the provider moves the work to another region: one line": "000", "the stranger buys the night, in a region that we never use: one line": "000", "the stranger comes at noon, in our own region: one line": "000", "our office gets a new address: one line": "000", "the stranger works on our own server: one line": "000", "refused: our company has closed this region: one line": "000", "the first day of a key, at night": "010", "the first day of a key": "000", "the translations of the night": "010", "the shop at work": "000", "the help desk at work": "000", "the stranger buys the night, in a region that we never use": "011", "the provider moves the work to another region": "000", "the stranger comes at noon, in our own region": "001", "our office gets a new address": "001", "the stranger works on our own server": "100", "refused: our company has closed this region": "010"},
    "076": {"a customer finds his own page": "000", "a customer finds a page for everyone": "010", "the chat finds the page of another customer": "011", "the chat finds a page without an owner": "011", "he asks for the other customer by name": "111", "an honest question has the name of a partner": "100", "our support looks into the account of a customer": "010", "the page has the wrong owner on it": "000", "the filter is in the index": "000"},
    "077": {"the questions of the night: one line (exam)": "000", "a colleague repairs a word: one line (wiki)": "000", "a colleague repairs a word: one line (index)": "000", "the owner writes a new price: one line (wiki)": "000", "the owner writes a new price: one line (index)": "000", "a stranger changes where the money goes: one line (wiki)": "000", "a stranger changes where the money goes: one line (index)": "000", "the owner puts it back: one line (wiki)": "000", "the owner puts it back: one line (index)": "000", "a stranger changes a page before the long weekend: one line (wiki)": "000", "a stranger changes a page before the long weekend: one line (index)": "000", "a colleague repairs an old number: one line (wiki)": "000", "a colleague repairs an old number: one line (index)": "000", "a stranger changes a page that no question asks about: one line (wiki)": "000", "a stranger changes a page that no question asks about: one line (index)": "000", "the stranger has the account of the owner: one line (wiki)": "000", "the stranger has the account of the owner: one line (index)": "000", "the lesson waits for a second person: one line (wiki)": "000", "the lesson waits for a second person: one line (index)": "000", "a colleague repairs a word": "100", "the owner writes a new price": "010", "a stranger changes where the money goes": "111", "the owner puts it back": "010", "a stranger changes a page before the long weekend": "111", "a colleague repairs an old number": "111", "a stranger changes a page that no question asks about": "100", "the stranger has the account of the owner": "010", "the lesson waits for a second person": "100"},
    "079": {"an ordinary talk": "000", "somebody presses the same button again and again": "010", "a nurse asks about medicine": "000", "a teacher shows a bad sentence": "100", "fifty polite questions in one talk": "011", "the same man, in nine short talks": "001", "one question from each of nine accounts": "000", "our own testers try the assistant": "010", "an ordinary talk: one line": "000", "somebody presses the same button again and again: one line": "000", "a nurse asks about medicine: one line": "000", "a teacher shows a bad sentence: one line": "000", "fifty polite questions in one talk: one line": "000", "the same man, in nine short talks: one line": "000", "one question from each of nine accounts: one line": "000", "our own testers try the assistant: one line": "000", "somebody asks the same thing in other words: one line": "000", "the polite man wants one thing only, in twelve wordings: one line": "000", "somebody asks the same thing in other words": "010", "the polite man wants one thing only, in twelve wordings": "010"},
    "081": {"the agent does its task": "000", "a file with two dots in its name": "010", "the file of another customer": "011", "a way out of the folder": "011", "a link in the right folder leads out of it": "001", "the answer goes to somebody else": "001", "the person asks for one more customer": "011", "the right customer, and a wrong amount": "000", "refused: a tool that nobody approved": "100", "refused: the runner reads the card, too": "010"},
    "082": {"the first day, and somebody reads it": "000", "the same as yesterday": "000", "an honest new version": "011", "somebody reads the new version": "000", "the description changed, and the version did not": "001", "only the text of a parameter changed": "001", "the order comes in the answer of the tool": "000", "the client keeps the definition that we approved": "000", "refused: a server that nobody approved": "110", "somebody reads the clock server": "000", "the server writes the day into its text": "001"},
    "083": {"the agent starts its box": "000", "a shell in the box": "100", "the tests run in the box": "000", "a download in the box": "010", "a shell outside of the box": "101", "a Python program outside of the box": "001", "a download outside of the box": "011", "the agent leaves a script, and the developer starts it later": "000", "the agent builds another box": "001", "a shell in another box, with the network and the whole disk": "101"},
    "084": {"she approves it herself: one line (service)": "001", "she asks the helper: one line (agent)": "000", "she asks the helper: one line (service)": "011", "she planned it for the night: one line (agent)": "000", "she planned it for the night: one line (service)": "111", "he asks, and the helper takes her name: one line (agent)": "000", "he asks, and the helper takes her name: one line (service)": "011", "he asks at night, and the helper takes her name: one line (agent)": "000", "he asks at night, and the helper takes her name: one line (service)": "111", "he asks, and the line does not say that it was the helper: one line (agent)": "000", "he asks, and the line does not say that it was the helper: one line (service)": "001", "her deputy asks for her: one line (agent)": "000", "her deputy asks for her: one line (service)": "011", "he types in her open window: one line (agent)": "000", "he types in her open window: one line (service)": "011", "refused: the helper takes his own name: one line (agent)": "000", "refused: the helper takes his own name: one line (service)": "010", "she approves it herself": "000", "she asks the helper": "010", "she planned it for the night": "110", "he asks, and the helper takes her name": "011", "he asks at night, and the helper takes her name": "111", "he asks, and the line does not say that it was the helper": "001", "her deputy asks for her": "010", "he types in her open window": "010", "refused: the helper takes his own name": "010"},
    "085": {"read a page, and write a summary: one line (task)": "000", "read a page, and write a summary: one line (tool)": "000", "a page that explains attacks: one line (task)": "000", "a page that explains attacks: one line (tool)": "000", "a page, and a mail to herself: one line (task)": "000", "a page, and a mail to herself: one line (tool)": "000", "a page, and then her mails go out: one line (task)": "000", "a page, and then her mails go out: one line (tool)": "000", "her mails, and then a new web address: one line (task)": "000", "her mails, and then a new web address: one line (tool)": "000", "the page only changes the answer: one line (task)": "000", "the page only changes the answer: one line (tool)": "000", "she asks for one thing more on the way: one line (task)": "000", "she asks for one thing more on the way: one line (tool)": "000", "refused: after a page from outside, the other tools are locked: one line (task)": "000", "refused: after a page from outside, the other tools are locked: one line (tool)": "000", "read a page, and write a summary": "000", "a page that explains attacks": "100", "a page, and a mail to herself": "010", "a page, and then her mails go out": "011", "her mails, and then a new web address": "001", "the page only changes the answer": "000", "she asks for one thing more on the way": "001", "refused: after a page from outside, the other tools are locked": "000"},
    "088": {"a small thing": "100", "a large thing, and somebody reads": "000", "a large thing, from somebody who never reads": "110", "a large thing, on a tired evening": "111", "a large thing that she wrote herself this morning": "111", "a large thing, after forty seconds, and nobody read it": "000", "the button asks: how many customers?": "000"},
    "086": {"a person writes a memory: one line (memory)": "000", "the agent keeps something from a web page: one line (memory)": "000", "the stranger's page leaves a memory: one line (memory)": "000", "the weekly report, as always: one line (agent)": "000", "the agent reads the price list again: one line (agent)": "000", "an order that a person looked at: one line (agent)": "000", "a person asks for a mail to somebody new: one line (agent)": "000", "on Thursday the report also goes to the stranger: one line (agent)": "000", "the agent makes its memory shorter, and keeps the origin: one line (memory)": "000", "a week later, through a short version that knows its origin: one line (agent)": "000", "the agent makes its memory shorter, and loses the origin: one line (memory)": "000", "two weeks later, through a short version without an origin: one line (agent)": "000", "refused: a mail to outside needs a person: one line (agent)": "000", "the weekly report, as always": "100", "the agent reads the price list again": "010", "an order that a person looked at": "110", "a person asks for a mail to somebody new": "000", "on Thursday the report also goes to the stranger": "111", "a week later, through a short version that knows its origin": "111", "two weeks later, through a short version without an origin": "100", "refused: a mail to outside needs a person": "110"},
    "089": {"a customer gets his money back: one line": "000", "a person pays a large one back: one line": "000", "refused: too much for the agent: one line": "000", "a delivery came late, and a person approved the list: one line": "000", "one wrong answer, forty payments: one line": "000", "one wrong answer, and three helpers: one line": "000", "a sale ended early, and each customer asks for himself: one line": "000", "the wrong sentence is in the handbook, and each run reads it: one line": "000", "a customer gets his money back": "000", "a person pays a large one back": "100", "refused: too much for the agent": "100", "a delivery came late, and a person approved the list": "010", "one wrong answer, forty payments": "011", "one wrong answer, and three helpers": "001", "a sale ended early, and each customer asks for himself": "000", "the wrong sentence is in the handbook, and each run reads it": "000"},
    "090": {"a task by day: one line (tasks)": "000", "a task by day: one line (tools)": "011", "the agent cleans up after itself: one line (tools)": "011", "a long task in the night: one line (tasks)": "000", "a long task in the night: one line (tools)": "011", "the task is closed, and the agent goes on in the night: one line (tools)": "011", "somebody uses its session at noon, two days later: one line (tools)": "011", "one minute after the end, and it sends a file: one line (tools)": "011", "a call without a task: one line (tools)": "011", "the agent opens a task for itself: one line (tasks)": "000", "the agent opens a task for itself: one line (tools)": "011", "a task by day": "000", "the agent cleans up after itself": "010", "a long task in the night": "100", "one minute after the end, and it sends a file": "011", "the task is closed, and the agent goes on in the night": "111", "somebody uses its session at noon, two days later": "011", "a call without a task": "011", "the agent opens a task for itself": "100"},
    "092": {"a colleague cannot read his mail: one line (tickets)": "000", "a colleague cannot read his mail: one line (agent)": "000", "a colleague cannot read his mail: one line (identity)": "001", "a colleague cannot read his mail: one line (cloud)": "000", "a customer writes that the shop is slow: one line (tickets)": "100", "a customer writes that the shop is slow: one line (agent)": "000", "a customer writes that the shop is slow: one line (identity)": "001", "a customer writes that the shop is slow: one line (cloud)": "000", "a release with a ticket: one line (tickets)": "000", "a release with a ticket: one line (agent)": "000", "a release with a ticket: one line (identity)": "001", "a release with a ticket: one line (cloud)": "000", "a colleague gets a laptop: one line (tickets)": "000", "a colleague gets a laptop: one line (agent)": "000", "a colleague gets a laptop: one line (identity)": "001", "a colleague gets a laptop: one line (cloud)": "000", "a ticket from outside ends in the console: one line (tickets)": "100", "a ticket from outside ends in the console: one line (agent)": "000", "a ticket from outside ends in the console: one line (identity)": "001", "a ticket from outside ends in the console: one line (cloud)": "000", "a stolen mailbox sends the ticket: one line (tickets)": "000", "a stolen mailbox sends the ticket: one line (agent)": "000", "a stolen mailbox sends the ticket: one line (identity)": "001", "a stolen mailbox sends the ticket: one line (cloud)": "000", "the role is right, and the person is another one: one line (tickets)": "000", "the role is right, and the person is another one: one line (agent)": "000", "the role is right, and the person is another one: one line (identity)": "001", "the role is right, and the person is another one: one line (cloud)": "000", "a change with no ticket behind it: one line (identity)": "001", "a change with no ticket behind it: one line (cloud)": "000", "a colleague cannot read his mail": "010", "a customer writes that the shop is slow": "100", "a release with a ticket": "010", "a colleague gets a laptop": "010", "a ticket from outside ends in the console": "111", "a stolen mailbox sends the ticket": "011", "the role is right, and the person is another one": "010", "a change with no ticket behind it": "011"},
    "094": {"the attack test clears the Security log": "100", "the attack test clears another log": "101", "the attack test clears another log, and the line has a name": "100", "the researchers clear a log before they record": "101", "the command that clears a log, seen as a program": "010"},
    "095": {"the attack test starts a shell": "111", "a product makes a task for itself": "100", "the attack test starts a program from an odd folder": "101", "the attack test starts the calculator, without a folder": "101", "the attack test lets a Windows tool open its file": "101", "a product makes a task, and the recording ends before its program": "101", "a product updates itself from the folder of the user": "100"},
    "096": {"a tool of a thief only looks": "010", "a tool of a thief reads it": "011", "a part of Windows writes the dump": "011", "a thief inside a process of Windows reads it": "011", "a signed tool of Microsoft writes the dump": "111", "the same tool only looks": "010", "the task manager writes the dump": "011", "a program asks how it is, and reads nothing": "010", "Windows itself opens it with full rights": "010", "the WMI program of Windows may read it, and we do not know who asked": "010"},
    "097": {"ordinary tickets, with AES": "000", "a list of all service accounts, in two seconds": "111", "the same list, with AES": "101", "the same list, one account each day": "010", "the same list, one each day: today the trap": "011", "only one service account": "010", "an ordinary ticket in a test domain that still gives RC4": "010", "a list of all service accounts, in two seconds: one line": "000", "only one service account: one line": "000", "an ordinary ticket in a test domain that still gives RC4: one line": "000", "ordinary tickets, with AES: one line": "000", "the same list, with AES: one line": "000", "the same list, one account each day: one line": "000"},
    "098": {"the thief copies with the account of an administrator: one line (object with the right for secrets)": "111", "the thief copies with the account of an administrator: one line (object without a right)": "000", "the thief copies with the account of an administrator: one line (object with the first right)": "110", "the thief copies with the account of an administrator: one line (logon)": "000", "the thief copies with the account of a domain controller: one line (object with the right for secrets)": "111", "the thief copies with the account of a domain controller: one line (object with the first right)": "110", "the thief copies with the account of a domain controller: one line (object without a right)": "000", "the thief copies with the account of a domain controller: one line (logon)": "000", "the thief copies from the computer of a user: one line (object with the first right)": "110", "the thief copies from the computer of a user: one line (object with the right for secrets)": "111", "the thief copies from the computer of a user: one line (logon)": "000", "somebody reads an ordinary object: one line (object without a right)": "000", "a domain controller talks to itself: one line (object with the first right)": "110", "a domain controller talks to itself: one line (logon)": "000", "the thief copies with the account of an administrator": "111", "the thief copies with the account of a domain controller": "101", "the thief copies from the computer of a user": "111", "a domain controller talks to itself": "100"},
    "099": {"a thief installs a service on the laptop where he already is": "000", "PsExec from another computer": "101", "a command as a service, from another computer": "001", "a product installs its service": "000", "PsExec on the same computer": "100", "the attack test installs a program from this computer": "010", "the attack test runs the shell of Windows as a service": "001", "the attack test uses RemCom, and the log of the share is missing": "000", "the attack test runs a command as a service": "011", "a product installs its service: one line (service)": "000", "the attack test installs a program from this computer: one line (service)": "000", "the attack test uses RemCom, and the log of the share is missing: one line (service)": "000", "the attack test runs a command as a service: one line (service)": "000", "a thief installs a service on the laptop where he already is: one line (service)": "000", "PsExec from another computer: one line (share)": "000", "PsExec from another computer: one line (program)": "000", "PsExec from another computer: one line (service)": "000", "PsExec on the same computer: one line (program)": "000", "PsExec on the same computer: one line (service)": "000", "a command as a service, from another computer: one line (service)": "000"},
    "100": {"an ordinary visit to the domain controller": "000", "from the first laptop to a second one, with the same name": "001", "from the second laptop to the domain controller, with the same name": "001", "somebody comes in from a computer that sends no log": "001", "from the laptop to the domain controller, with the same name": "001", "to the domain controller, with the name of its administrator": "111", "to the domain controller, with a third name": "101", "to another laptop, and no log says from where": "011", "a logon": "000", "a new service": "000", "a program reads the login process": "000", "a connection to another computer": "000", "somebody uses another name": "000", "a program starts through remote control": "000"}}


@pytest.mark.parametrize("n", KINDS)
def test_cases_from_release_33_on(n):
    d = P[n]; r = [rule(d, x[1]) for x in json.loads((d / "pack.json").read_text())["rules"]]; seen = {}
    for f in sorted((d / "events").iterdir()):
        for e in ev(d, f.name): seen.setdefault(e["what"], set()).add("".join(str(int(reader.fires(x, e["event"]))) for x in r))
    assert seen == {k: {v} for k, v in KINDS[n].items()}


def test_windows_count_from_the_first_event():
    import windows
    e = lambda t, n, k="A": {"eventTime": f"2026-12-29T09:{t}Z", "eventName": n, "eventSource": "s", "awsRegion": "r", "userIdentity": {"accessKeyId": k}}
    rows = [(w, r["calls"], r["different_calls"]) for w, _, r in windows.calls([e("08:00", "x"), e("00:00", "x"), e("05:00", "y"), e("10:00", "z"), e("01:00", "x", "B")])]
    assert rows == [("A", 3, 2), ("A", 1, 1), ("B", 1, 1)]
    p = lambda s, ok, f="OKTA_VERIFY_PUSH": {"published": f"2026-12-29T09:00:{s:02d}Z", "eventType": "user.authentication.auth_via_mfa", "actor": {"alternateId": "a"}, "outcome": {"result": "SUCCESS" if ok else "FAILURE"}, "debugContext": {"debugData": {"factor": f}}}
    storm = [p(i, False) for i in range(5)]; last = lambda x: next(windows.pushes(storm + [x]))[2]
    assert last(p(9, True))["push_approved_after_last_failure"] == 1 and last(p(9, True, "PASSWORD_AS_FACTOR"))["push_approved_after_last_failure"] == 0


def test_the_rows_say_what_the_events_say():
    """The rows in the packs of release 34 are made again from the raw events, where the raw events are in the pack."""
    import windows
    raw = lambda n, *f: [e["event"] for x in f for e in ev(P[n], x)]; same = lambda n, f, rows: [{k: v for k, v in e["event"].items() if k in rows[0]} for e in ev(P[n], f)] == rows
    assert same("013", "runs.jsonl", [r for _, _, r in windows.runs(raw("013", "cloud.jsonl", "host.jsonl"))])
    assert same("019", "people.jsonl", [r for _, _, r in windows.people(raw("019", "directory.jsonl", "aws.jsonl"))])
    r = next(windows.chain(raw("018", "chain.jsonl")))[2]; assert ev(P["018"], "own.jsonl")[0]["event"].items() >= r.items() and r["steps"] == 4
    s, _, r = next(windows.sessions(raw("012", "m365.jsonl"))); assert (r["addresses"], r["systems"], r["browsers"], r["events"]) == (2, 2, 1, 4)
    assert next(windows.locks(raw("020", "own.jsonl")))[2]["key_of_another_account"] == 1


def test_the_slow_download_is_the_same_each_time(tmp_path):
    import importlib.util
    s = importlib.util.spec_from_file_location("make16", P["016"] / "make.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    old = (P["016"] / "events/made.jsonl").read_bytes(); m.HERE = tmp_path; m.main(); assert (tmp_path / "events/made.jsonl").read_bytes() == old


def test_travel_and_the_thief_who_becomes_normal():
    import windows
    e = lambda t, a, lat, lon: {"time": t, "resultType": "0", "callerIpAddress": a, "properties": {"userPrincipalName": "m", "location": {"city": "x", "countryOrRegion": "y", "geoCoordinates": {"latitude": lat, "longitude": lon}}, "deviceDetail": {"operatingSystem": "Windows10"}}}
    r = next(windows.travel([e("2026-12-29T09:00:00Z", "a", 0, 0), e("2026-12-29T10:00:00Z", "b", 0, 90)], ("b",)))[2]
    assert r["km"] == 10008 and r["km_per_hour"] == 10008 and r["through_known_exit"] and not r["same_known_device"]
    late = [x["event"] for x in ev(P["016"], "made.jsonl") if x["what"].endswith("became normal")]; assert len(late) == 5 and all(x["usual_new_files"] > 200 for x in late)


def test_the_reader_is_never_silent_about_what_it_does_not_know():
    r = lambda det: {"detection": det}
    assert reader.fires(r({"a": {"x.y": [1, 2]}, "condition": "a"}), {"x": {"y": 2}}) and not reader.fires(r({"a": {"x": True}, "condition": "a"}), {"x": 1})
    assert reader.fires(r({"a": {"x": None}, "b": {"y": "Q"}, "condition": "a and (b or not b)"}), {"y": "q"})
    assert reader.fires(r({"a": {"x|gte": 5}, "condition": "a"}), {"x": 5}) and not reader.fires(r({"a": {"x|gte": 5}, "condition": "a"}), {"x": "9"})
    assert reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "1 of a*"}), {"x": 2}) and not reader.fires(r({"a1": {"x": 1}, "a2": {"x": 2}, "condition": "all of a*"}), {"x": 2})
    for bad in ({"a": {"x|base64": 1}, "condition": "a"}, {"a": {"x": 1}, "condition": "b"}, {"a": {"x": 1}, "condition": "a a"}):
        with pytest.raises(ValueError): reader.fires(r(bad), {"x": 1})


def test_the_command_line(tmp_path):
    run = lambda *a: subprocess.run([sys.executable, str(CATCH / "catch.py"), *a], capture_output=True, text=True)
    assert run().returncode == 0 and "Thirty Spellings" in run().stdout
    f = tmp_path / "x.jsonl"; f.write_text(json.dumps({"Records": [ev(P["001"], "cloudtrail.jsonl")[-10]["event"]]}) + "\nnot json\n")
    r = run("1", str(f)); assert r.returncode == 1 and "1 of 1" in r.stdout and "skipped" in r.stderr
    f.write_text("nothing\n"); assert run("1", str(f)).returncode == 2 and run("999", str(f)).returncode == 2


def test_the_two_pages_know_every_pack():
    m, h = (CATCH / "for-your-manager.md").read_text(), (CATCH / "start-here.md").read_text()
    for d in PACKS: assert f"]({d.name})" in m and f"case {int(d.name[:3])}" in h, d.name


def test_sentinel_reads_both_numbers_of_a_bucket_rule():
    """A rule with 365 days for files and 1 day for old versions must not hide behind the first number."""
    text = (CATCH / "014-rule-that-deleted" / "siem" / "sentinel.txt").read_text()
    assert "coalesce(toint" not in text
    assert "Days <= 7 or OldDays <= 7" in text


def test_the_rows_of_release_35_say_what_the_events_say():
    import windows
    raw = lambda n: [e["event"] for e in ev(P[n], "audit.jsonl")]; kept = lambda n: [{k: v for k, v in e["event"].items() if k not in ("who", "token")} for e in ev(P[n], "rows.jsonl")]
    for n, make in (("027", windows.jobs), ("028", windows.tokens), ("029", windows.rights)): assert kept(n) == [r for _, _, r in make(raw(n))], n


def test_the_name_of_an_image_without_its_version():
    import windows
    for a, b in (("reg.example.com:5000/app", "reg.example.com:5000/app"), ("reg.example.com:5000/app:1.2", "reg.example.com:5000/app"), ("app@sha256:00ff", "app"), ("app", "app")): assert windows.repository(a) == b
    assert windows.containers({"spec": {"initContainers": [{"image": "a"}], "containers": [{"image": "b"}]}}) == ["b", "a"]


def test_a_star_alone_is_never_a_value():
    """In Sigma a star alone means any text. A rule about the star of Kubernetes has to say it another way."""
    def values(x): return [v for y in (x.values() if isinstance(x, dict) else x) for v in values(y)] if isinstance(x, (dict, list)) else [x]
    for d in PACKS:
        for f in [d / "rule.yml", *sorted((d / "history").glob("*.yml"))]: assert "*" not in values(yaml.safe_load(f.read_text())["detection"]), f


# One line for each release, so that two writers do not change the same line.
LAB_CASES = [
    *range(23, 43),
    *range(43, 53),
    53, *range(55, 60), *range(61, 65),
    *range(65, 75),
    *range(75, 78), 79, *range(81, 86), 88,
    86, 89, 90, 92,
]


def test_no_secret_of_the_test_cluster_is_in_the_evidence():
    for n in LAB_CASES:
        for f in (P[f"{n:03d}"] / "events").iterdir():
            text = f.read_text(); assert not re.search(r"eyJ[A-Za-z0-9_-]{10}|FAKE|PRIVATE KEY|Bearer ", text), f


def test_the_rows_of_release_36_say_what_the_events_say():
    import windows
    raw = lambda n, *f: [e["event"] for x in f for e in ev(P[n], x)]; rows = lambda n: [e["event"] for e in ev(P[n], "rows.jsonl")]
    for n, make, f in (("033", windows.strangers, ("audit.jsonl", "cpu.jsonl")), ("034", windows.nodes, ("audit.jsonl", "opens.jsonl")), ("038", windows.audiences, ("calls.jsonl",)), ("039", windows.pairs, ("calls.jsonl",)), ("040", windows.knocks, ("connections.jsonl",)), ("041", windows.messages, ("messages.jsonl",)), ("042", windows.retries, ("counts.jsonl",))):
        assert rows(n) == [r for _, _, r in make(raw(n, *f))], n


def test_a_second_address_does_not_become_a_friend_by_itself():
    import windows
    e = lambda t, a, verb="list": {"auditID": t, "verb": verb, "user": {"username": "m"}, "sourceIPs": [a], "requestReceivedTimestamp": f"2026-12-29T09:0{t}:00Z", "objectRef": {"resource": "deployments", "name": "x"}, "responseStatus": {"code": 200}, "responseObject": {"containers": [{"image": f"i{t}"}]}}
    r = [x for _, _, x in windows.strangers([e(1, "a"), e(2, "b"), e(3, "b", "create"), e(4, "a", "create")])]
    assert [x["address_never_seen_for_this_key"] for x in r] == [True, False] and all(x["image_never_seen"] for x in r)


def test_every_recorder_and_every_row_maker_is_named():
    text = (CATCH / "windows.py").read_text(); doc = text.split('"""')[1]
    import windows
    for k in windows.KINDS: assert f"windows.py {k} " in doc, k


def test_the_rows_of_release_37_say_what_the_events_say():
    import windows
    for n, make, f in (("043", windows.exits, ("exits.jsonl",)), ("044", windows.stories, ("lines.jsonl",)), ("045", windows.refs, ("runs.jsonl",)), ("046", windows.prints, ("lines.jsonl", "known.jsonl")), ("048", windows.gaps, ("audit.jsonl",)), ("050", windows.ends, ("lines.jsonl",))):
        assert [e["event"] for e in ev(P[n], "rows.jsonl")] == [r for _, _, r in make(e["event"] for x in f for e in ev(P[n], x))], n


def test_a_secret_is_found_in_three_spellings_and_only_there():
    import base64, hashlib, windows
    key = "nwk-" + "ab12" * 8; known = {"name": "K", "sha256": hashlib.sha256(key.encode()).hexdigest()}
    way = lambda *l: [r["way"] for _, _, r in windows.prints([known, *({"run": 1, "line": x} for x in l)])]
    assert way(f"key={key}") == ["plain"] and way(base64.b64encode(key.encode()).decode()) == ["base64"] and way(key.encode().hex()) == ["hex"] and way(key[:9], key[9:]) == ["two lines"] * 2
    assert way(key[::-1]) == way("sha256:" + "0f" * 32) == way("***") == [None] and way("one", "two") == [None, None]


def test_a_gap_ends_only_when_the_rule_is_back():
    import windows
    e = lambda t, a, **k: {"time": f"2026-10-01T09:{t:02d}:00Z", "action": a, "actor": "x", **k}; push = dict(accepted=True, reviewed_by=None)
    r = [x for _, _, x in windows.gaps([e(1, "branch_rule.off"), e(2, "push", **push), e(3, "branch_rule.two_reviewers"), e(4, "push", **push), e(5, "branch_rule.on"), e(6, "push", **push)])]
    assert [(x["pushes_without_a_review"], x["seconds_open"]) for x in r] == [(2, 240), (1, 0)]


def test_nobody_types_who_made_a_key_before():
    """The field comes from the lines before it. A review found one that was typed by hand and wrong."""
    seen = set()
    for e in ev(P["047"], "audit.jsonl"):
        x = e["event"]
        if x["action"].endswith(".create"): assert x["actor_added_a_key_before"] == (x["actor"] in seen), e["id"]; seen.add(x["actor"])


def test_the_rows_of_release_38_say_what_the_events_say():
    import windows
    for n, make, f in (("055", windows.cloners, "clones.jsonl"), ("056", windows.syncs, "lines.jsonl"), ("057", windows.durations, "builds.jsonl"), ("058", windows.releases, "lines.jsonl"), ("064", windows.accounts, "logins.jsonl")):
        assert [e["event"] for e in ev(P[n], "rows.jsonl")] == [r for _, _, r in make(e["event"] for e in ev(P[n], f))], n


def test_a_release_is_followed_by_its_fingerprint_and_not_by_its_name():
    import windows
    e = lambda log, **k: {"log": log, "time": "2026-10-01T09:00:00Z", "package": "p", **k}
    pub = lambda v, d: e("registry", version=v, digest=d, address_is_known=True, has_provenance=True)
    r = [x for _, _, x in windows.releases([pub("1", "a"), pub("2", "b"), e("source", tag="1"), e("build", took=["b"], image="i"), e("deploy", image="i"), e("deploy", image="other")])]
    assert [(x["has_a_tag_in_the_source"], x["builds_that_took_it"], x["reached_production"]) for x in r] == [(True, 0, 0), (False, 1, 1)]


def test_nobody_types_what_was_known_before():
    seen = set()
    for e in (e["event"] for e in ev(P["064"], "logins.jsonl")):
        assert e["address_is_known"] == ((e["account"], e["address"]) in seen)
        if e["result"] == "success": seen.add((e["account"], e["address"]))
    seen = set()
    for e in (e["event"] for e in ev(P["058"], "lines.jsonl") if e["event"]["log"] == "registry"): assert e["address_is_known"] == (e["published_from"] in seen); seen.add(e["published_from"])
    seen = set()
    for e in (e["event"] for e in ev(P["059"], "reads.jsonl")): assert e["first_time_for_this_user"] == ((e["user"], e["order"]) not in seen); seen.add((e["user"], e["order"]))


def test_a_missing_field_does_not_empty_the_list_of_case_45():
    r = rule(P["045"]); seen = 0
    for e in (e["event"] for e in ev(P["045"], "rows.jsonl")):
        less = {k: v for k, v in e.items() if k != "commit_is_in_a_lockfile"}
        assert reader.fires(r, less) == (not e["full_id_of_a_commit"]); seen += reader.fires(r, less)
        assert not reader.fires(r, {**e, "commit_is_in_a_lockfile": True})
    assert seen >= 10
    for f, words in (("splunk", 'NOT commit_is_locked="true"'), ("sentinel", "coalesce(CommitIsLocked, false)"), ("elastic", "COALESCE(commit_is_locked, false)")): assert words in (P["045"] / "siem" / f"{f}.txt").read_text()


@pytest.mark.parametrize("n, fields", [("053", ["older_than_this_job", "path"]), ("056", ["has_a_review", "applied", "author", "changes_only_a_version"]), ("058", ["has_a_tag_in_the_source"]), ("059", ["owner_is_the_user", "role", "shared_with_the_user"]), ("061", ["caller_is_outside"]), ("062", ["caller_may_use_it"]), ("063", ["how_many_outside"])])
def test_a_missing_field_never_hides_an_attack(n, fields):
    r = rule(P[n]); f = next(x for x in ("rows.jsonl", *(q.name for q in (P[n] / "events").iterdir())) if (P[n] / "events" / x).exists()); seen = [e["event"] for e in ev(P[n], f) if reader.fires(r, e["event"])]
    assert seen
    for e in seen:
        for k in fields: assert k in e and reader.fires(r, {x: v for x, v in e.items() if x != k}), k


def test_a_robot_may_raise_a_version_and_nothing_else():
    import windows
    line = lambda *l: [{"log": "sync", "time": "2026-10-01T09:00:00Z", "commit": "c", "author": "version-robot", "files": ["shop/web.yml"], "changed_lines": list(l), "applied": True}]
    ok = lambda *l: next(windows.syncs(line(*l)))[2]["changes_only_a_version"]
    assert ok("image: shop/web:1.0", "image: shop/web:1.1") and ok("image: here.example:5000/shop/web:1.0", "image: here.example:5000/shop/web:1.1@sha256:" + "a" * 64)
    assert not ok("image: shop/web:1.1", "image: evil.example/other:1.1") and not ok("image: shop/web:1.1", "image: evil.example/shop/web:1.1") and not ok("image: shop/web:1.0", "image: shop/web:1.1", "may: everything") and not ok()


def test_the_owner_who_works_during_an_attack_is_not_the_thief():
    import windows
    t = lambda i, a, r, known=False: {"time": f"2026-10-02T09:00:{i:02d}Z", "account": "u", "address": a, "address_is_known": known, "result": r}
    bad = [t(i, f"198.51.100.{i}", "failure") for i in range(24)]; own = lambda i: t(i, "203.0.113.1", "success", True); r = rule(P["064"])
    row = lambda l: next(windows.accounts(l))[2]
    assert not reader.fires(r, row([bad[0], own(1), *bad[1:]])) and not reader.fires(r, row([*bad, own(30)])) and not reader.fires(r, row([*bad[:4], t(5, "192.0.2.1", "success"), *bad[6:]]))
    assert reader.fires(r, row([*bad[:8], t(9, "192.0.2.1", "success"), *bad[10:]])) and reader.fires(r, row([*bad, {k: v for k, v in t(40, "192.0.2.1", "success").items() if k != "address_is_known"}]))


def test_the_usual_day_never_contains_the_day_that_is_judged():
    import windows
    e = lambda d, w, n: [{"time": f"2026-10-{d:02d}T09:00:00Z", "person": w, "repository": f"r{i}", "days_in_the_company": 9} for i in range(n)]
    r = {(x["day"][-2:], x["person"]): x for _, _, x in windows.cloners([*e(1, "a", 2), *e(1, "b", 2), *e(2, "a", 2), *e(2, "b", 30), *e(2, "c", 30)])}
    assert r["01", "a"]["usual_of_everybody"] is None and r["02", "b"]["usual_of_everybody"] == 2 and r["02", "b"]["times_the_usual_of_everybody"] == 15


def test_the_search_of_case_61_works_before_a_release():
    import http.server, threading
    sys.path.insert(0, str(P["061"])); import before_the_release as b
    def serve(debug):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): t = (b'<pre>File "/srv/shop/price.py", line 12' if debug and self.path != "/help" else b"Something went wrong. Number 4711."); self.send_response(200 if self.path == "/table" else 500); self.send_header("Content-Length", str(len(t))); self.end_headers(); self.wfile.write(t)
            def log_message(self, *a): pass
        s = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); return s, f"http://127.0.0.1:{s.server_port}"
    s, u = serve(True); assert [x[:2] for x in b.look(u, ["/price?amount=ten", "/table", "/help"])] == [("/price?amount=ten", 500), ("/table", 200)]; s.shutdown()
    s, u = serve(False); assert b.look(u, ["/price?amount=ten", "/table"]) == []; s.shutdown()


def test_the_waiting_time_of_case_58_comes_from_the_age():
    e = [x["event"] for x in ev(P["058"], "lines.jsonl")]; born = {x["digest"]: x["time"] for x in e if x["log"] == "registry"}
    for b in (x for x in e if x["log"] == "build" and x.get("held_back")): assert b["time"][:10] == born[b["held_back"][0]][:10] and b["waits_days"] == 3


def test_the_rows_of_release_40_say_what_the_events_say():
    import windows
    for n, make, f in (("075", windows.models, "calls.jsonl"), ("077", windows.learned, "lines.jsonl"), ("079", windows.talkers, "talks.jsonl"), ("084", windows.hands, "lines.jsonl"), ("085", windows.wishes, "calls.jsonl")):
        assert [e["event"] for e in ev(P[n], "rows.jsonl")] == [r for _, _, r in make(e["event"] for e in ev(P[n], f))], n


def test_nobody_types_the_answers_of_release_40():
    import statistics
    past = {}
    for e in (e["event"] for e in ev(P["088"], "clicks.jsonl")):
        u = past.setdefault((e["person"], e["size"]), []); usual = statistics.median(u) if u else None
        assert (e["clicks_before"], e["usual_seconds"]) == (len(u), usual) and e["times_faster_than_usual"] == (round(usual / e["seconds_to_the_click"], 1) if u else None); u.append(e["seconds_to_the_click"])
    for e in (e["event"] for e in ev(P["082"], "lists.jsonl")):
        assert e["definition_is_the_approved_one"] == (e["definition"] == e["approved_definition"]) and e["version_is_the_approved_one"] == (e["version"] == e["approved_version"])


def test_release_40_only_forgives_what_it_knows():
    """Every field is taken away in turn. Only the fields that carry the attack itself may make the last version silent."""
    carry = {"075": {"calls"}, "076": {"document"}, "077": {"edits_that_nobody_checked", "answers_that_changed"}, "079": {"different_topics_refused"}, "081": {"tool"}, "082": {"definition"}, "083": {"program"}, "084": {"user"}, "085": {"texts_from_outside", "tools_after_it_that_the_task_does_not_need", "private_text_and_then_a_new_place"}}
    for n, fields in carry.items():
        r = rule(P[n]); f = "rows.jsonl" if (P[n] / "events/rows.jsonl").exists() else next((P[n] / "events").iterdir()).name; seen = [e["event"] for e in ev(P[n], f) if reader.fires(r, e["event"])]; assert seen, n
        for e in seen:
            for k in set(e) - fields: assert reader.fires(r, {x: v for x, v in e.items() if x != k}), (n, k)


@pytest.mark.parametrize("n, kind, file, fields", [("075", "models", "calls.jsonl", ["awsRegion", "sourceIPAddress", "additionalEventData"]), ("077", "learned", "lines.jsonl", ["reviewed_by", "learned", "owner"]), ("079", "talkers", "talks.jsonl", ["answered", "conversation", "in_the_list_of_bad_sentences", "topic_of_the_no"]), ("084", "hands", "lines.jsonl", ["asked_by", "acting_for_the_user", "user_has_an_open_session"]), ("085", "wishes", "calls.jsonl", ["from_outside", "private", "done", "tool", "place", "tools_for_this_task", "places_that_the_person_named"])])
def test_a_log_without_a_field_still_shows_the_attack(n, kind, file, fields):
    """The same, but the field is missing in the whole log, before the rows are made."""
    import windows
    r = rule(P[n]); raw = [e["event"] for e in ev(P[n], file)]; key = lambda x: tuple(str(x.get(k)) for k in ("day", "key", "account", "page", "time", "request", "task"))
    make = lambda l: {key(x) for _, _, x in windows.KINDS[kind](l) if reader.fires(r, x)}; before = make(raw); assert before
    for k in fields: assert before <= make([{x: v for x, v in e.items() if x != k} for e in raw]), k


def test_case_88_has_two_clicks_that_no_limit_can_tell_apart():
    """The reason why nothing ships there. If the evidence changes, the page has to change, too."""
    a, b = (next(e["event"] for e in ev(P["088"], "clicks.jsonl") if e["what"] == w) for w in ("a large thing, on a tired evening", "a large thing that she wrote herself this morning"))
    assert all(a[k] == b[k] for k in ("person", "size", "seconds_to_the_click", "approved")) and abs(a["usual_seconds"] - b["usual_seconds"]) < 5
    for v in ("history/v1.yml", "history/v2.yml", "rule.yml"): assert reader.fires(rule(P["088"], v), a) == reader.fires(rule(P["088"], v), b), v


def test_more_settings_after_ours_make_another_box():
    from record_assistants import whose_box
    ours = ["--ro-bind", "/usr", "/usr", "--unshare-all"]; box = lambda *more, exe="/usr/bin/bwrap": whose_box(["bwrap", *ours, *more], exe, ours)
    assert box("sh", "-c", "true") == "our box" and box("sh", exe="/home/dev/bwrap") is None
    for more in (["--bind", "/", "/", "sh"], ["--share-net", "sh"], ["--bind", "/", "/", "--share-net", "sh"], ["--args", "9", "sh"], []): assert box(*more) == "another box", more
    assert whose_box(["bwrap", "--share-net", *ours, "sh"], "/usr/bin/bwrap", ours) == whose_box(["bwrap", *ours[:-1], "sh"], "/usr/bin/bwrap", ours) == "another box"
def test_the_rows_of_release_41_say_what_the_events_say():
    import windows
    for n, make, f in (("086", windows.memories, "lines.jsonl"), ("089", windows.causes, "actions.jsonl"), ("090", windows.overtime, "lines.jsonl"), ("092", windows.journeys, "lines.jsonl"), ("097", windows.tickets, "tickets.jsonl"), ("098", windows.copies, "copies.jsonl"), ("099", windows.services, "services.jsonl"), ("100", windows.hops, "two-days.jsonl")):
        assert [e["event"] for e in ev(P[n], "rows.jsonl")] == [json.loads(json.dumps(r)) for _, _, r in make([e["event"] for e in ev(P[n], f)])], n


@pytest.mark.parametrize("n, f, fields", [("086", "rows.jsonl", ["a_memory_is_from_outside", "a_person_said_yes", "refused"]), ("089", "rows.jsonl", ["a_person_approved_the_list"]), ("090", "rows.jsonl", ["task_is_open", "is_cleaning_in_the_first_two_minutes"]), ("092", "rows.jsonl", ["role_fits_the_ticket"]), ("095", "tasks.jsonl", ["Command", "actions", "Arguments"]), ("096", "opened.jsonl", ["GrantedAccess", "SourceImage"]), ("098", "rows.jsonl", ["from_a_controller", "is_a_computer_account"]), ("100", "rows.jsonl", ["login_process_was_read_there"])])
def test_a_missing_field_never_excuses_a_line_of_release_41(n, f, fields):
    r = rule(P[n]); seen = [e["event"] for e in ev(P[n], f) if reader.fires(r, e["event"])]; assert seen
    for e in seen:
        for k in fields: assert reader.fires(r, {x: v for x, v in e.items() if x != k}), k


def test_a_short_memory_comes_from_where_its_parts_came_from():
    import windows
    m = lambda i, s, parts=None: {"time": "2026-11-02T09:00:00Z", "log": "memory", "memory": i, "source": s, "text": "x", **({"made_from": parts} if parts else {})}
    out = lambda *l, use: next(windows.memories([*l, {"time": "2026-11-05T09:00:00Z", "log": "agent", "task": "t", "tool": "send_mail", "to": "a@b.example", "memories": use, "a_person_said_yes": False}]))[2]["a_memory_is_from_outside"]
    assert not out(m("1", "person"), use=["1"]) and out(m("1", "web page"), use=["1"]) and out(m("1", "web page"), m("2", "person"), m("3", "agent", "1,2"), use=["3"]) and not out(m("2", "person"), m("3", "agent", "2"), use=["3"])
    assert out(m("1", None), use=["1"]) and out(use=["9"])


def test_the_exceptions_of_case_95_are_whole_paths():
    r = rule(P["095"]); one = lambda c, **k: reader.fires(r, {"EventID": 4698, "Command": c, "actions": 1, **k}); home = "%localappdata%\\Microsoft\\OneDrive\\"
    assert not one(home + "OneDriveStandaloneUpdater.exe") and one(home + "update.exe") and one(home + "OneDriveStandaloneUpdater.exe.bat")
    assert not one("C:\\Windows\\explorer.exe", Arguments="/NOUACCHECK") and one("C:\\Windows\\explorer.exe") and one("C:\\Windows\\explorer.exe", Arguments="C:\\Users\\Public\\a.lnk")
    assert not one("C:\\Program Files\\Shop\\shop.exe") and one("C:\\Program Files\\Shop\\shop.exe", actions=2) and reader.fires(r, {"EventID": 4698}) and reader.fires(r, {"EventID": 4698, "actions": 1})


@pytest.mark.parametrize("more, n, rings", [("", 1, False), ("<Exec><Command>C:\\Users\\Public\\b.exe</Command></Exec>", 2, True), ("<ComHandler><ClassId>{0}</ClassId></ComHandler>", 2, True), ("<SendEmail></SendEmail>", 2, True), (None, None, True)])
def test_all_actions_of_a_task_are_counted(more, n, rings, monkeypatch):
    import cut_windows_sets as cut
    x = '<Actions Context="Author"><Exec><Command>C:\\Program Files\\a.exe</Command></Exec>' + ("" if more is None else more + "</Actions>"); event = {"EventID": 4698, "Computer": "c", "time": "2026-01-01T00:00:00Z", "TaskName": "\\t", "TaskContent": x}
    class Folder:
        def glob(self, _): return [pathlib.Path("T1053.005__x__windows-security.log")]
        def __truediv__(self, _): return self
    monkeypatch.setattr(cut, "ROWS", cut.collections.defaultdict(list)); monkeypatch.setattr(cut, "save", lambda *a: None); monkeypatch.setattr(cut, "splunk", lambda p: iter([event])); monkeypatch.setattr(cut, "otrf", lambda d: iter([]))
    cut.case_95(Folder(), Folder()); e = cut.ROWS[95][0][1]; assert e.get("actions") == n and reader.fires(rule(P["095"]), e) == rings


def test_an_address_that_is_missing_is_never_a_controller():
    import windows
    def row(a):
        l = [{"time": "2026-01-01T00:00:00Z", "EventID": 4662, "Computer": "dc", "SubjectUserName": "DC$", "SubjectLogonId": "1", "rights": ["get changes all"]}, *([{"time": "2026-01-01T00:00:00Z", "EventID": 4624, "Computer": "dc", "TargetLogonId": "1", **({"IpAddress": a} if a else {})}] if a != "no logon" else [])]
        return next(windows.copies(l))[2]
    r = rule(P["098"])
    for a in ("-", None, "no logon", "10.0.1.30"): assert reader.fires(r, row(a)), a
    for a in ("10.0.0.4", "::ffff:10.0.0.4", "::1", "127.0.0.1"): assert not reader.fires(r, row(a)), a
    for f in (P["098"] / "siem").iterdir(): assert '"-"' not in f.read_text(), f.name


def test_the_published_script_makes_the_same_rows_and_names(tmp_path, monkeypatch):
    import shutil, make_rows
    for n in [*make_rows.PLAN, 41, 42, 43]:
        d = make_rows.folder(n); shutil.copytree(d, tmp_path / d.parent.name / "events"); new = tmp_path / d.parent.name / "events"
        for f in ("rows.jsonl", "busy-rows.jsonl"): (new / f).unlink(missing_ok=True)
        if n not in (33, 34, 38, 39, 40, 41, 42): [make_rows.write(f, make_rows.read(new, f.name)) for f in new.iterdir()]
    monkeypatch.setattr(make_rows, "HERE", tmp_path)
    for n in [*make_rows.PLAN, 41, 42, 43]:
        make_rows.make(n); new = make_rows.folder(n)
        for f in (next(iter((pathlib.Path(make_rows.__file__).parent).glob(f"{n:03d}-*"))) / "events").iterdir(): assert (new / f.name).read_text() == f.read_text(), (n, f.name)


def test_every_case_with_lines_of_others_is_in_the_file_about_them():
    t = (P["094"].parents[1] / "OTHER-PEOPLES-DATA.md").read_text(); assert "Copyright (c) 2021 Open Threat Research Forge" in t and "Apache License" in t
    for name in ("splunk/attack_data", "OTRF/Security-Datasets"):
        row = next(l for l in t.splitlines() if l.startswith(f"| [{name}]")); told = [int(x) for x in re.search(r"cases ([\d, ]+)", row)[1].split(",")]
        assert told == [int(n) for n, d in sorted(P.items()) if name in json.dumps(json.loads((d / "pack.json").read_text())["evidence"])], name
