#!/usr/bin/env python3
"""Makes one row out of many events. One event cannot answer "how many different things did this key ask?", so the rules of cases 9, 11 to 13, 15, 16, 18 to 20, 27 to 29, 33, 34, 38 to 46, 48, 50, 55 to 58, 64, 66 to 70, 72, 74, 75, 77, 79, 84 to 86, 89, 90, 92 and 97 to 100 read these rows.

  python3 catch/windows.py calls cloudtrail.jsonl     one row for each access key and window
  python3 catch/windows.py pushes okta.jsonl          one row for each user and window
  python3 catch/windows.py sessions sign-ins.jsonl    one row for each session, Okta or Microsoft 365
  python3 catch/windows.py runs both.jsonl            one row for each Run Command, CloudTrail and process starts in one file
  python3 catch/windows.py travel entra.jsonl 198.51.100.20,198.51.100.21     one row for each change of address, then the exits of your VPN
  python3 catch/windows.py downloads cloudtrail.jsonl one row for each identity and day
  python3 catch/windows.py chain cloudtrail.jsonl     one row for each access key and day
  python3 catch/windows.py people both.jsonl          one row for each person, Microsoft 365 audit and CloudTrail in one file
  python3 catch/windows.py locks cloudtrail.jsonl     one row for each identity, bucket and hour
  python3 catch/windows.py jobs audit.jsonl           one row for each change of a CronJob, from the audit log of Kubernetes
  python3 catch/windows.py tokens audit.jsonl 10.244. 10.0.0.     one row for each token of a service account, then how the addresses of pods and of nodes begin
  python3 catch/windows.py rights audit.jsonl         one row for each account and window
  python3 catch/windows.py strangers both.jsonl       one row for each new workload, the audit log and the readings of the processor in one file
  python3 catch/windows.py nodes both.jsonl 10.0.0.   one row for each node and window, the audit log and the opened files in one file, then how the addresses of nodes begin
  python3 catch/windows.py audiences calls.jsonl "gateway>shop,shop>orders"     one row for each token, then the calls that your design has
  python3 catch/windows.py pairs calls.jsonl          one row for each day, caller and callee
  python3 catch/windows.py knocks connections.jsonl   one row for each workload and day
  python3 catch/windows.py messages both.jsonl        one row for each message that was read, the logs of producer and consumer in one file
  python3 catch/windows.py retries counts.jsonl       one row for each caller and run, next to its own earlier runs
  python3 catch/windows.py exits exits.jsonl          one row for each workload, outside address and day, from the proxy at the exit
  python3 catch/windows.py stories lines.jsonl        one row for each trace, the logs of services, database and sensor in one file
  python3 catch/windows.py refs runs.jsonl            one row for each action in a run, next to its earlier runs
  python3 catch/windows.py prints both.jsonl          one row for each line of a build log, the lines and the fingerprints of your secrets in one file
  python3 catch/windows.py gaps audit.jsonl           one row for each change of a branch rule, and one for each push outside of these
  python3 catch/windows.py ends both.jsonl            one row for each token of a job, the logs of the runner and of the called service in one file
  python3 catch/windows.py cloners clones.jsonl       one row for each person and day, next to his own days and to the days of everybody
  python3 catch/windows.py syncs both.jsonl           one row for each commit that the cluster took, the logs of reviews and of the controller in one file
  python3 catch/windows.py durations builds.jsonl     one row for each build, next to the ten before it
  python3 catch/windows.py releases all.jsonl         one row for each version of a package, from the registry to production
  python3 catch/windows.py accounts logins.jsonl      one row for each account and hour
  python3 catch/windows.py counters reads.jsonl       one row for each account and hour, with the numbers that it read
  python3 catch/windows.py works queries.jsonl        one row for each query, next to the earlier ones of the same caller
  python3 catch/windows.py carts steps.jsonl          one row for each visit to a shop that ended with a payment
  python3 catch/windows.py promises answers.jsonl     one row for each answer of a partner, next to the earlier answers
  python3 catch/windows.py phones lines.jsonl         one row for each address and hour, from the question about a number to the open account
  python3 catch/windows.py digits answers.jsonl       one row for each answer, with what we know about the numbers in it and without the numbers
  python3 catch/windows.py shown both.jsonl           one row for each answer that a browser showed, the answers and the reports of the browser in one file
  python3 catch/windows.py models cloudtrail.jsonl    one row for each key, day and region that called a model
  python3 catch/windows.py learned lines.jsonl        one row for each page that an assistant learned again, the logs of the wiki, the index and the exam in one file
  python3 catch/windows.py talkers talks.jsonl        one row for each account and day of an assistant
  python3 catch/windows.py hands both.jsonl           one row for each call of a service, next to the person who asked the helper
  python3 catch/windows.py wishes calls.jsonl         one row for each task of an agent
  python3 catch/windows.py memories both.jsonl       one row for each act of an agent, the log of its memory and the log of its tools in one file
  python3 catch/windows.py causes actions.jsonl      one row for each first answer, with everything that came from it
  python3 catch/windows.py overtime both.jsonl       one row for each call of an agent, next to its task
  python3 catch/windows.py journeys all.jsonl        one row for each session, from the ticket to the cloud
  python3 catch/windows.py tickets tickets.jsonl srv_sql9    one row for each account and ten minutes, then the name of your trap
  python3 catch/windows.py copies both.jsonl 10.0.0.4        one row for each copy of the directory, then the addresses of your domain controllers
  python3 catch/windows.py services both.jsonl       one row for each new service, the events 7045, 5145 and Sysmon 1 and 5 in one file
  python3 catch/windows.py hops all.jsonl 10.0.1.4=SCRANTON,10.0.0.4=NEWYORK     one row for each person who goes to another computer, then the addresses of yours

A line is one event, as the log writes it. The files in the folders events/ of the packs have two more fields around each event, so take the field event out of them first. A window starts at the first event, not at a round minute."""
import base64, binascii, hashlib, json, math, re, statistics, sys
import unicodedata
from collections import defaultdict
from datetime import datetime
when = lambda s: datetime.fromisoformat(s[:19]).timestamp()


def groups(events, who, at, seconds=600):
    """Events of one owner, cut when ten minutes are over."""
    by = defaultdict(list)
    for e in events:
        if who(e): by[who(e)].append(e)
    for w, l in by.items():
        l.sort(key=at); part = []
        for e in l:
            if part and when(at(e)) - when(at(part[0])) >= seconds: yield w, part; part = []
            part.append(e)
        if part: yield w, part


def calls(events):
    for w, l in groups(events, lambda e: (e.get("userIdentity") or {}).get("accessKeyId"), lambda e: e["eventTime"]):
        n = lambda f: len({e[f] for e in l})
        yield w, l, {"start": l[0]["eventTime"], "calls": len(l), "different_calls": n("eventName"), "services": n("eventSource"), "regions": n("awsRegion"), "refused": sum(bool(e.get("errorCode")) for e in l)}


def pushes(events):
    """Okta. A push that failed, and what came after the last of them. The factor decides, because Okta writes a password with the same event type."""
    l0 = [e for e in events if e["eventType"] == "user.authentication.auth_via_mfa"]
    for w, l in groups(l0, lambda e: e["actor"]["alternateId"], lambda e: e["published"]):
        push = lambda e: e["debugContext"]["debugData"].get("factor") == "OKTA_VERIFY_PUSH"; ok = lambda e: e["outcome"]["result"] == "SUCCESS"
        bad = [i for i, e in enumerate(l) if push(e) and not ok(e)]; first = bad[0] if bad else len(l); last = bad[-1] if bad else len(l)
        yield w, l, {"start": l[0]["published"], "failed_pushes": len(bad), "success_after_first_failure": sum(ok(e) for e in l[first:]), "push_approved_after_last_failure": sum(ok(e) and push(e) for e in l[last:]), "reason": sorted({e["outcome"]["reason"] for e in l if e["outcome"].get("reason")})}


def sessions(events):
    """One session id, and everything that used it. The phone that answers a push is not a second visitor, so it is counted alone."""
    by = defaultdict(list)
    for e in events:
        if "authenticationContext" in e:
            a = e["client"].get("userAgent") or {}; phone = e["client"].get("device") == "Mobile" and (e.get("debugContext") or {}).get("debugData", {}).get("factor") == "OKTA_VERIFY_PUSH"
            by[e["authenticationContext"].get("externalSessionId")].append((e["published"], e["actor"]["alternateId"], e["client"]["ipAddress"], a.get("os"), a.get("browser"), (e["client"].get("geographicalContext") or {}).get("country"), phone))
        elif e.get("DeviceProperties"):
            d = {x["Name"]: x["Value"] for x in e["DeviceProperties"]}; by[d.get("SessionId")].append((e["CreationTime"], e["UserId"], e["ClientIP"], d.get("OS"), d.get("BrowserType"), None, False))
    for s, l in by.items():
        if not s: continue
        l.sort(); n = lambda i, rows: len({r[i] for r in rows if r[i]}); own = [r for r in l if not r[6]]
        yield s, l, {"start": l[0][0], "user": l[0][1], "events": len(l), "addresses": n(2, l), "countries": n(5, l), "phone_answers": len(l) - len(own), "addresses_without_phone": n(2, own), "systems": n(3, own), "browsers": n(4, own)}


def runs(events):
    """The cloud knows who sent a command, and the server knows what ran. The id of the command is in both."""
    by = defaultdict(lambda: {"sent": [], "ran": []})
    for e in events:
        if e.get("eventName") == "SendCommand" and not e.get("errorCode"): by[e["responseElements"]["command"]["commandId"]]["sent"].append(e)
        m = re.search(r"orchestration[\\/]([0-9a-f-]{36})[\\/]", e.get("ParentCommandLine") or "")
        if m: by[m[1]]["ran"].append(e)
    for c, x in by.items():
        s = x["sent"][0] if x["sent"] else None; u = s["userIdentity"] if s else {}
        yield c, x["sent"] + x["ran"], {"start": s["eventTime"] if s else x["ran"][0]["UtcTime"], "sent_by": u.get("userName") or (u.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName") or "nobody that we know", "document": s["requestParameters"]["documentName"] if s else "not known", "servers_that_ran_it": len({e["Computer"] for e in x["ran"]}), "what_ran": [e["CommandLine"] for e in x["ran"]]}


def travel(events, exits=()):
    """Successful sign-ins of one person. A row for each change of address."""
    by = defaultdict(list); system = lambda s: re.sub(r"[^a-z]", "", (s or "").lower())
    for e in events:
        if e.get("resultType") == "0": by[e["properties"]["userPrincipalName"]].append(e)
    for w, l in by.items():
        l.sort(key=lambda e: e["time"])
        for a, b in zip(l, l[1:]):
            if a["callerIpAddress"] == b["callerIpAddress"]: continue
            p, q = (x["properties"]["location"] for x in (a, b)); (y1, x1), (y2, x2) = ([math.radians(v) for v in (x["geoCoordinates"]["latitude"], x["geoCoordinates"]["longitude"])] for x in (p, q))
            km = 2 * 6371 * math.asin(math.sqrt(math.sin((y2 - y1) / 2) ** 2 + math.cos(y1) * math.cos(y2) * math.sin((x2 - x1) / 2) ** 2)); seconds = when(b["time"]) - when(a["time"]); d = [x["properties"]["deviceDetail"] for x in (a, b)]
            yield w, [a, b], {"start": a["time"], "from": f"{p['city']}, {p['countryOrRegion']}", "to": f"{q['city']}, {q['countryOrRegion']}", "countries": len({p["countryOrRegion"], q["countryOrRegion"]}), "seconds": round(seconds), "km": round(km), "km_per_hour": round(km / max(seconds, 1) * 3600), "through_known_exit": any(x["callerIpAddress"] in exits for x in (a, b)), "same_known_device": bool(d[0].get("deviceId")) and d[0].get("deviceId") == d[1].get("deviceId"), "same_system": system(d[0].get("operatingSystem")) == system(d[1].get("operatingSystem"))}


def name(e): u = e["userIdentity"]; return u.get("userName") or (u.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName")


def downloads(events, days=30):
    """Bytes and new files of one identity on one day, next to its own last month. New means: not read by this identity in that month."""
    by = defaultdict(lambda: defaultdict(list))
    for e in events:
        if e.get("eventName") == "GetObject" and not e.get("errorCode"): by[name(e)][e["eventTime"][:10]].append((e["requestParameters"]["key"], e["additionalEventData"]["bytesTransferredOut"]))
    for w, per in by.items():
        past = []
        for d in sorted(per):
            keys = {k for k, _ in per[d]}; seen = set().union(*(p["keys"] for p in past[-days:])); row = {"keys": keys, "bytes": sum(b for _, b in per[d]), "new": len(keys - seen)}
            usual = [p for p in past[-days:]][-days:]; m = lambda f: statistics.median(p[f] for p in usual[1:]) if len(usual) > 7 else None; times = lambda v, u: None if u is None else round(v / max(u, 1), 1)
            yield w, per[d], {"start": d, "files": len(keys), "bytes": row["bytes"], "new_files": row["new"], "days_of_history": len(usual), "usual_bytes": m("bytes"), "usual_new_files": m("new"), "times_its_usual_bytes": times(row["bytes"], m("bytes")), "times_its_usual_new_files": times(row["new"], m("new"))}
            past.append(row)


ASKED, LISTED, TAKEN, REMOVED = {"GetCallerIdentity"}, {"ListBuckets", "ListObjects", "ListObjectsV2", "ListObjectVersions"}, {"GetObject", "CopyObject"}, {"DeleteObject", "DeleteObjects", "DeleteBucket", "PutBucketLifecycle"}


def chain(events):
    """The life of one access key in one day. A step counts once, in any order. Refused calls count for the first two steps only."""
    for w, l in groups(events, lambda e: (e.get("userIdentity") or {}).get("accessKeyId"), lambda e: e["eventTime"], 86400):
        n = lambda s, bad=False: sum(e["eventName"] in s and (bad or not e.get("errorCode")) for e in l); c = {"asked_who_it_is": n(ASKED, True), "lists": n(LISTED, True), "reads": n(TAKEN), "removals": n(REMOVED)}
        yield w, l, {"identity": name(l[0]), "start": l[0]["eventTime"], "calls": len(l), **c, "steps": sum(v > 0 for v in c.values()), "addresses": len({e.get("sourceIPAddress") for e in l})}


def people(events):
    """One person in two clouds: a role was given in the directory, the role was used in AWS, and the trust of AWS was changed. The name joins them."""
    by = defaultdict(lambda: {"grants": [], "used": [], "trust": []})
    for e in events:
        if e.get("Operation", "").startswith("Add app role assignment"): by[e["UserId"].lower()]["grants"] += [m["NewValue"] for m in e["ModifiedProperties"] if m["Name"] == "AppRole.Value"]
        elif e.get("requestParameters", {}).get("roleSessionName"): by[e["requestParameters"]["roleSessionName"].lower()]["used"].append(e["requestParameters"]["roleArn"])
        elif e.get("eventName") in ("UpdateSAMLProvider", "CreateSAMLProvider", "CreateOpenIDConnectProvider", "UpdateAssumeRolePolicy"): by[e["userIdentity"]["principalId"].split(":", 1)[-1].lower()]["trust"].append(e["eventName"])
    for w, x in by.items(): yield w, x, {"person": w, "role_grants_in_directory": len(x["grants"]), "grants_that_name_an_aws_role": sum("arn:aws:iam" in g for g in x["grants"]), "times_the_role_was_used": len(x["used"]), "trust_changes_in_aws": len(x["trust"])}


def locks(events):
    """Files that were written again with a key, and files that were removed, by one identity in one bucket and one hour."""
    ev = [e for e in events if e.get("eventName") in ("CopyObject", "PutObject", "DeleteObject", "DeleteObjects") and not e.get("errorCode")]
    for w, l in groups(ev, lambda e: (name(e), e["requestParameters"]["bucketName"]), lambda e: e["eventTime"], 3600):
        P = "x-amz-server-side-encryption-"; acct = lambda e: (e["requestParameters"].get(P + "aws-kms-key-id") or "").split(":")[4:5]; own = lambda e: P + "customer-algorithm" in e["requestParameters"]
        written = [e for e in l if e["eventName"] in ("CopyObject", "PutObject")]; key = [e for e in written if own(e) or acct(e)]; gone = [e for e in l if e["eventName"].startswith("Delete")]
        yield w[0], l, {"start": l[0]["eventTime"], "bucket": w[1], "written_with_a_named_key": len(key), "key_of_another_account": sum(bool(acct(e)) and acct(e)[0] != e["recipientAccountId"] for e in key), "key_that_aws_does_not_have": sum(own(e) for e in key), "copied_onto_itself": sum(e["requestParameters"].get("x-amz-copy-source", "").lstrip("/") == f"{w[1]}/{e['requestParameters'].get('key')}" for e in written), "removals": len(gone)}


def containers(x):
    """Every image in an object of Kubernetes, wherever the pod is inside it."""
    if isinstance(x, list): return [i for y in x for i in containers(y)]
    if not isinstance(x, dict): return []
    return [c["image"] for k in ("containers", "initContainers", "ephemeralContainers") for c in x.get(k) or [] if isinstance(c, dict) and c.get("image")] + [i for k, y in x.items() if k not in ("containers", "initContainers", "ephemeralContainers") for i in containers(y)]


def repository(image): return re.sub(r"(@sha256:.*|:[^:/]*)$", "", image)


def jobs(events, system=("kube-system",)):
    """Each change of a CronJob, and the images that no earlier object used. The version behind the name does not count. It needs the level RequestResponse for these objects."""
    seen = set()
    for e in sorted(events, key=lambda e: e["requestReceivedTimestamp"]):
        if (e.get("responseStatus") or {}).get("code", 0) >= 400: continue
        images = containers(e.get("responseObject")); o = e.get("objectRef") or {}
        if o.get("resource") == "cronjobs" and e["verb"] in ("create", "patch", "update"): yield e["user"]["username"], [e], {"start": e["requestReceivedTimestamp"], "verb": e["verb"], "namespace": o["namespace"], "job": o.get("name") or e["responseObject"]["metadata"]["name"], "images": images, "system_namespace": o["namespace"] in system, "repositories_never_seen": len({repository(i) for i in images} - seen)}
        seen |= {repository(i) for i in images}


def tokens(events, pods=("10.244.",), nodes=("10.0.0.",)):
    """Each token has an id in the audit log. A token that was made for a pod also has the name of the pod."""
    by = defaultdict(list); X = "authentication.kubernetes.io/"
    for e in events:
        for i in ((e.get("user") or {}).get("extra") or {}).get(X + "credential-id", []): by[i].append(e)
    for i, l in by.items():
        l.sort(key=lambda e: e["requestReceivedTimestamp"]); a = [e["sourceIPs"][0] for e in l]; p, n = sum(x.startswith(tuple(pods)) for x in a), sum(x.startswith(tuple(nodes)) for x in a); pod = l[0]["user"]["extra"].get(X + "pod-name", [None])[0]
        yield i, l, {"start": l[0]["requestReceivedTimestamp"], "account": l[0]["user"]["username"], "made_for_a_pod": pod is not None, "pod": pod, "calls": len(l), "from_pods": p, "from_nodes": n, "from_elsewhere": len(l) - p - n, "addresses": len(set(a))}


def rights(events):
    """Who asked what he may do, and what he listed in the same ten minutes."""
    ok = [e for e in events if e.get("objectRef") and (e.get("user") or {}).get("username")]
    for w, l in groups(ok, lambda e: e["user"]["username"], lambda e: e["requestReceivedTimestamp"]):
        yield w, l, {"account": w, "start": l[0]["requestReceivedTimestamp"], "is_a_program": w.startswith("system:serviceaccount:"), "questions_about_rights": sum(e["objectRef"]["resource"] in ("selfsubjectrulesreviews", "selfsubjectaccessreviews") for e in l), "different_lists": len({e["objectRef"]["resource"] for e in l if e["verb"] == "list"}), "refused": sum(e["responseStatus"]["code"] == 403 for e in l)}


def strangers(events):
    """Who started a new workload, from where, with which image, and what the processor did in the time after it. The credential has an id in the audit log."""
    ev = sorted((e for e in events if "auditID" in e and (e.get("responseStatus") or {}).get("code", 0) < 400), key=lambda e: e["requestReceivedTimestamp"]); cpu, seen, home = defaultdict(list), set(), defaultdict(set)
    for e in events:
        if "cpu_percent" in e: cpu[e["workload"]].append(e["cpu_percent"])
    for e in ev:
        who = ((e["user"].get("extra") or {}).get("authentication.kubernetes.io/credential-id") or [e["user"].get("username")])[0]; a = e["sourceIPs"][0]; o = e.get("objectRef") or {}; images = {repository(i) for i in containers(e.get("responseObject"))}
        if e["verb"] == "create" and o.get("resource") in ("deployments", "daemonsets", "statefulsets", "jobs", "cronjobs", "pods") and images:
            c = cpu.get(o.get("name"), []); yield e["user"]["username"], [e], {"start": e["requestReceivedTimestamp"], "who": e["user"]["username"], "workload": o["name"], "image": sorted(images)[0], "image_never_seen": bool(images - seen), "address": a, "address_never_seen_for_this_key": bool(home[who]) and a not in home[who], "cpu_readings": len(c), "cpu_middle": round(statistics.median(c)) if c else None, "cpu_lowest": min(c) if c else None}
        seen |= images; home[who].add(a) if a in home[who] or not home[who] else None  # a new address does not become a friend by itself


def nodes(events, own=("10.0.0.",)):
    """The identity of a node in the audit log, next to the pods on this node that opened its key."""
    ev = [{"node": e["user"]["username"][12:], "at": e["requestReceivedTimestamp"], "e": e} for e in events if "auditID" in e and (e.get("user") or {}).get("username", "").startswith("system:node:")] + [{"node": e["node"], "at": e["time"], "f": e} for e in events if "file" in e]
    for n, l in groups(ev, lambda x: x["node"], lambda x: x["at"]):
        c = [x["e"] for x in l if "e" in x]; f = [x["f"] for x in l if "f" in x]; ok = [e for e in c if e["responseStatus"]["code"] < 400]; secret = {e["objectRef"].get("namespace") for e in ok if e["objectRef"]["resource"] == "secrets"}
        yield n, l, {"node": n, "start": l[0]["at"], "key_of_the_node_opened_by_a_pod": sum("/kubelet/pki/" in x["file"] for x in f), "opened_by": sorted({x["workload"] for x in f}), "calls": len(c), "calls_from_a_node": sum(e["sourceIPs"][0].startswith(tuple(own)) for e in c), "calls_from_elsewhere": sum(not e["sourceIPs"][0].startswith(tuple(own)) for e in c), "namespaces_of_secrets": len(secret), "refused": len(c) - len(ok)}


def audiences(events, design=("gateway>shop", "shop>orders", "orders>payments")):
    """The way of one token. The design is a list of calls that somebody wrote down."""
    by = defaultdict(list)
    for e in events: by[e["token"]].append(e)
    for t, l in by.items():
        l.sort(key=lambda e: e["time"]); out = [e for e in l if not e["service_is_in_audience"] and e["status"] < 400]; new = {f'{e["caller"]}>{e["service"]}' for e in l} - set(design)
        yield t, l, {"token": t, "start": l[0]["time"], "user": l[0]["user"], "audience": l[0]["audience"], "services": list(dict.fromkeys(e["service"] for e in l)), "accepted_outside_the_audience": len(out), "calls_outside_the_design": len(new), "refused": sum(e["status"] >= 400 for e in l), "traces": len({e["trace"] for e in l})}


def pairs(events):
    """Who called whom, and since when we know the two and the pair. Only calls that were answered."""
    days = defaultdict(set)
    for e in events:
        if e["answered"]: days[e["day"]].add((e["caller"], e["callee"]))
    for d in sorted(days):
        past = [days[x] for x in days if x < d]; known = lambda n: sum(any(n in p for p in x) for x in past)
        for a, b in sorted(days[d]): yield f"{a}>{b}", [], {"day": d, "caller": a, "callee": b, "days_with_this_pair": sum((a, b) in x for x in past), "days_we_know_the_caller": known(a), "days_we_know_the_callee": known(b)}


def knocks(events):
    """How many different doors one workload tried. A door is an address and a port."""
    door = lambda e: (e["destination"], e["port"])
    for w, l in groups(events, lambda e: e["source_workload"], lambda e: e["time"], 86400):
        most = max(len({door(e) for e in p}) for _, p in groups(l, lambda e: "x", lambda e: e["time"]))
        yield w, l, {"workload": w, "start": l[0]["time"], "connections": len(l), "refused": sum(not e["answered"] for e in l), "different_doors": len({door(e) for e in l}), "different_doors_that_refused": len({door(e) for e in l if not e["answered"]}), "most_doors_in_ten_minutes": most}


def messages(events):
    """Each message that was read, next to what the producer wrote about it. The queue gives each message an id, and the producer has to log it."""
    made = {(e["queue"], e["message"]): e for e in events if e["log"] == "producer"}; traces = {e["trace"] for e in made.values() if e["trace"]}; seen = set()
    for e in sorted((e for e in events if e["log"] == "consumer"), key=lambda e: e["time"]):
        k = (e["queue"], e["message"]); m = made.get(k); yield e["message"], [e], {"time": e["time"], "queue": e["queue"], "message": e["message"], "order": e["order"], "has_a_trace": e["trace"] is not None, "producer_knows_the_trace": e["trace"] in traces, "producer_knows_the_message": m is not None, "produced_by": m and m["producer"], "same_content": m is not None and m["content"] == e["content"], "read_before": k in seen, "error": e["error"]}; seen.add(k)


def retries(events):
    """Second and later attempts of one caller, next to the middle of its own earlier runs."""
    past = defaultdict(list)
    for e in sorted(events, key=lambda e: e["run"]):
        k = (e["caller"], e["callee"]); u = statistics.median(past[k]) if past[k] else 0; yield e["caller"], [e], {**e, "errors_percent": round(100 * e["errors"] / e["calls"]), "earlier_runs": len(past[k]), "usual_retries": u, "times_its_usual_retries": round(e["retries"] / max(u, 1), 1)}; past[k].append(e["retries"])


def exits(events):
    """What one workload sent to one address on one day, next to its own earlier days."""
    by = defaultdict(lambda: defaultdict(list))
    for e in events: by[e["workload"]][e["time"][:10]].append(e)
    for w, per in by.items():
        for d in sorted(per):
            past = [x for x in sorted(per) if x < d]; usual = statistics.median(sum(e["bytes_sent"] for e in per[x]) for x in past) if past else 0
            for h in dict.fromkeys(e["host"] for e in per[d]):
                l = [e for e in per[d] if e["host"] == h]; out, back = (sum(e[k] for e in l) for k in ("bytes_sent", "bytes_received"))
                yield w, l, {"day": d, "workload": w, "host": h, "entry_in_the_list": l[0]["entry_in_the_list"], "entry_has_a_star": "*" in (l[0]["entry_in_the_list"] or ""), "refused": sum(not e["allowed"] for e in l), "bytes_sent": out, "sends_more_than_it_gets": out > back, "days_we_know_the_workload": len(past), "days_with_this_host": sum(any(e["host"] == h for e in per[x]) for x in past), "usual_bytes_of_a_day": usual, "times_its_usual_bytes": round(out / usual, 1) if usual else None}


def stories(events):
    """One trace, and what the database and the sensor saw while its services were at work. These two do not know the trace, so the name of the service and the time join them."""
    ev = list(events); S = [e for e in ev if e["log"] == "service"]; rest = [e for e in ev if e["log"] != "service"]; by = defaultdict(list); used = set()
    for e in S: by[e["trace"]].append(e)
    row = lambda t, l, more: {"trace": t, "start": min(e.get("began") or e["time"] for e in l + more), "came_through_the_gateway": any(e["service"] == "gateway" for e in l), "services": list(dict.fromkeys(e["service"] for e in sorted(l, key=lambda e: e["began"]))), "errors": sum(e["status"] >= 500 and e["service"] != "gateway" for e in l), "rows_read": sum(e.get("rows", 0) for e in more), "programs_started": sorted({e["program"] for e in more if "program" in e})}
    for t, l in by.items():
        if t is None: continue
        more = [(i, e) for i, e in enumerate(rest) if any(s["service"] == e["service"] and s["began"] <= e["time"] <= s["time"] for s in l)]; used |= {i for i, _ in more}; yield t, l, {**row(t, l, [e for _, e in more]), "programs": len({e["program"] for _, e in more if "program" in e})}
    for s in by.get(None, []):  # a service without a number: its work has no beginning
        more = [(i, e) for i, e in enumerate(rest) if i not in used and s["service"] == e["service"] and s["began"] <= e["time"] <= s["time"]]; used |= {i for i, _ in more}
        if more: yield "none", [s], {**row(None, [s], [e for _, e in more]), "programs": len({e["program"] for _, e in more if "program" in e})}


def refs(events):
    """Did the same name in the same workflow bring another commit than the last time?"""
    last = {}
    for e in sorted(events, key=lambda e: e["run"]):
        k = (e["workflow"], e["action"], e["ref"]); yield e["workflow"], [e], {**e, "full_id_of_a_commit": e["kind_of_ref"] == "commit", "same_name_other_commit": k in last and last[k] != e["commit"]}; last[k] = e["commit"]


def readings(text):
    """The words of a line, and what they are in base64 or in hex."""
    for w in re.findall(r"[^\s\"'=:,]+=*", text):
        yield "plain", w
        with_ = [("hex", lambda x: bytes.fromhex(x)), ("base64", lambda x: base64.b64decode(x, validate=True))]
        for name, f in with_:
            try: yield name, f(w).decode()
            except (ValueError, binascii.Error): pass


def prints(events):
    """What a build log says when you read it like a thief: decoded, and with the next line behind it. Only fingerprints of the secrets are needed."""
    ev = list(events); known = {e["sha256"] for e in ev if "sha256" in e}; L = [e for e in ev if "line" in e]; hit = lambda t: next((n for n, w in readings(t) if hashlib.sha256(w.encode()).hexdigest() in known), None)
    for i, e in enumerate(L):
        near = lambda j: 0 <= j < len(L) and L[j]["run"] == e["run"]; way = hit(e["line"]) or ("two lines" if near(i + 1) and hit(e["line"] + L[i + 1]["line"]) or near(i - 1) and hit(L[i - 1]["line"] + e["line"]) else None)
        yield str(e["run"]), [e], {**e, "looks_like_a_key": bool(re.search(r"nwk-[0-9a-f]{32}", e["line"])), "long_random_text": bool(re.search(r"[A-Za-z0-9+/]{32,}", e["line"])), "known_secret_after_decoding": way is not None, "way": way}


def gaps(events):
    """From the first change of the rule until it is as before, and what went into the branch in this time without a second person. A push outside of such a time has its own row."""
    ev = sorted(events, key=lambda e: e["time"]); WEAKER, BACK = {"branch_rule.off", "branch_rule.exception_added"}, {"branch_rule.on", "branch_rule.exception_removed"}; gap = None
    row = lambda a, b, l: {"start": a["time"], "changed_by": a["actor"], "change": a["action"].split(".")[-1], "changes_of_the_rule": sum(e["action"].startswith("branch_rule.") for e in l), "seconds_open": round(when(b["time"]) - when(a["time"])), "off_at_midnight": any(e["action"] == "nightly_check" and not e["rule_is_on"] for e in l), "pushes_without_a_review": sum(e["action"] == "push" and e["accepted"] and not e["reviewed_by"] for e in l), "refused_pushes": sum(e["action"] == "push" and not e["accepted"] for e in l)}
    for e in ev:
        if gap:
            gap.append(e)
            if e["action"] in BACK: yield gap[0]["actor"], gap, row(gap[0], e, gap); gap = None
        elif e["action"] in WEAKER: gap = [e]
        elif e["action"] != "nightly_check": yield e["actor"], [e], row(e, e, [e])


def ends(events):
    """The life of a token next to the life of its job."""
    ev = list(events); jobs_ = {e["token"]: e for e in ev if e["log"] == "runner"}; by = defaultdict(list)
    for e in ev:
        if e["log"] == "api": by[e["token"]].append(e)
    for t, l in by.items():
        j = jobs_[t]; end = when(j["ended"]); late = [e for e in l if when(e["time"]) > end]; ok = [e for e in l if e["status"] < 400]
        yield t, l, {"token": t, "job": j["job"], "start": j["began"], "minutes_of_the_job": round((end - when(j["began"])) / 60), "uses": len(l), "uses_from_another_address": sum(e["address"] != j["address"] for e in l), "oldest_use_in_minutes": round(max(when(e["time"]) - when(j["began"]) for e in l) / 60), "accepted_after_the_end": sum(e in late for e in ok), "seconds_after_the_end": round(max((when(e["time"]) - end for e in ok if e in late), default=0)), "refused_after_the_end": sum(e["status"] >= 400 for e in late)}


def cloners(events):
    """How many different repositories one person copied on a day. A new colleague has no usual day, so the middle of everybody stands next to his own. Both are from the days before, and never from the day itself."""
    by = defaultdict(lambda: defaultdict(list))
    for e in events: by[e["person"]][e["time"][:10]].append(e)
    days = defaultdict(list)
    for per in by.values():
        for d, l in per.items(): days[d].append(len({e["repository"] for e in l}))
    for w, per in by.items():
        for d in sorted(per):
            past = [len({e["repository"] for e in per[x]}) for x in sorted(per) if x < d]; l = per[d]; n = len({e["repository"] for e in l}); own = statistics.median(past) if past else None; all_past = [x for y, v in days.items() if y < d for x in v]; everybody = statistics.median(all_past) if all_past else None
            yield w, l, {"day": d, "person": w, "days_in_the_company": l[0]["days_in_the_company"], "clones": len(l), "different_repositories": n, "days_we_know": len(past), "its_own_usual": own, "times_its_own_usual": round(n / own, 1) if own else None, "usual_of_everybody": everybody, "times_the_usual_of_everybody": round(n / everybody, 1) if everybody else None}


def same_image(line):
    """The image without its version: image: shop/web:1.1 gives shop/web. Another name or another registry is not a new version."""
    m = re.fullmatch(r"image:\s*(\S+?)(?::[\w][\w.-]*)?(?:@sha256:[0-9a-f]+)?", line); return m and m[1]


def syncs(events):
    """What the cluster took from the repository, and if a second person had said yes to exactly this commit."""
    ev = list(events); yes = {e["commit"]: e for e in ev if e["log"] == "review"}
    for e in ev:
        if e["log"] == "sync": y = yes.get(e["commit"]); yield e["author"], [e], {**{k: e[k] for k in ("time", "commit", "author", "files", "changed_lines", "applied")}, "has_a_review": y is not None, "ticket": y and y["ticket"], "changes_only_a_version": len({same_image(l) for l in e["changed_lines"]}) == 1 and None not in {same_image(l) for l in e["changed_lines"]}}


def durations(events, registry="registry.example"):
    """How much longer a build took than the middle of the ten before it."""
    past = []
    for e in sorted(events, key=lambda e: e["build"]):
        u = statistics.median(past[-10:]) if len(past) > 4 else None; yield str(e["build"]), [e], {**e, "usual_seconds": u, "longer_by_percent": round(100 * (e["seconds"] - u) / u) if u else 0, "calls_somebody_else": any(h != registry for h in e["called"])}; past.append(e["seconds"])


def releases(events):
    """One version of a package. The source and the registry share the version, the registry and the build share the fingerprint, the build and production share the image."""
    ev = list(events); of = lambda k: [e for e in ev if e["log"] == k]; tags = {(e["package"], e["tag"]) for e in of("source")}
    for p in of("registry"):
        b = [e for e in of("build") if p["digest"] in e["took"]]; img = {e["image"] for e in b}; held = sum(p["digest"] in e.get("held_back", []) for e in of("build"))
        yield p["package"], [p], {"time": p["time"], "package": p["package"], "version": p["version"], "address_is_known": p["address_is_known"], "has_provenance": p["has_provenance"], "has_a_tag_in_the_source": (p["package"], p["version"]) in tags, "builds_that_took_it": len(b), "builds_that_held_it_back": held, "reached_production": sum(e["image"] in img for e in of("deploy"))}


def accounts(events):
    """The logins of one account in one hour. Many addresses that fail for one name are somebody who has a list of addresses."""
    for w, l in groups(events, lambda e: e["account"], lambda e: e["time"], 3600):
        bad = [e for e in l if e["result"] == "failure"]; first = l.index(bad[0]) if bad else len(l); one = defaultdict(int)
        for e in bad: one[e["address"]] += 1
        yield w, l, {"account": w, "start": l[0]["time"], "logins": len(l), "failures": len(bad), "addresses_that_failed": len(one), "most_failures_from_one_address": max(one.values(), default=0), "success_after_failures": sum(e["result"] == "success" for e in l[first:]), "new_address_gets_in_after_five": sum(e["result"] == "success" and not e.get("address_is_known") and len({b["address"] for b in l[:i] if b["result"] == "failure"}) >= 5 for i, e in enumerate(l))}


def counters(events, desk=("help desk",)):
    """How many different things one account read in an hour, and how many of them stand one after the other. The owner is in our log, so the row also says when a rule about the owner would have spoken."""
    for w, l in groups(events, lambda e: e["account"], lambda e: e["time"], 3600):
        ok = [e for e in l if e["status"] < 400]; seen, best, run, last = [], 0, 0, None
        for e in ok:
            if e["order"] not in seen: seen.append(e["order"])
            run = run + 1 if last is not None and e["order"] == last + 1 else 1; best = max(best, run); last = e["order"]
        other = [i for i, e in enumerate(l, 1) if e["status"] < 400 and e["owner"] != w and e["role"] not in desk]; many = next((i for i in range(1, len(l) + 1) if len({e["order"] for e in l[:i] if e["status"] < 400}) >= 20), None)
        yield w, l, {"account": w, "role": l[0]["role"], "start": l[0]["time"], "requests": len(l), "different_orders": len(seen), "longest_run": best, "refused": len(l) - len(ok), "orders_of_somebody_else": len({e["order"] for e in ok if e["owner"] != w}), "first_order_of_somebody_else_at_request": other[0] if other else None, "twenty_different_orders_at_request": many}


def works(events):
    """The work behind one query, next to the middle of the queries of this caller on earlier days. Somebody without a past is compared with everybody. Today is never a part of the past, or a visitor would be his own usual after one heavy query. The first day of a log has nothing to compare with."""
    own, everybody, today, day = defaultdict(list), [], [], None
    for e in sorted(events, key=lambda e: e["time"]):
        if e["time"][:10] != day:
            for x in today: own[x["caller"]].append(x["work"]); everybody.append(x["work"])
            today, day = [], e["time"][:10]
        past = own[e["caller"]] or everybody; u = statistics.median(past) if past else None; yield e["caller"], [e], {**e, "queries_on_earlier_days": len(own[e["caller"]]), "usual_work": u, "times_the_usual_work": round(e["work"] / max(u, 1), 1) if u is not None else 1}
        if e["status"] < 400: today.append(e)


def carts(events):
    """One visit that ended with a payment. The steps before it, and the time between the first step and the payment."""
    by = defaultdict(list)
    for e in events: by[e["visit"]].append(e)
    for v, l in by.items():
        l.sort(key=lambda e: e["time"]); pay = next((e for e in l if e["step"] == "pay"), None); had = lambda s: any(e["step"] == s for e in l)
        ms = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        if pay: yield v, l, {"visit": v, "account": pay["account"], "start": l[0]["time"], "program": pay["program"], "started_by": pay["started_by"], "saw_the_product": had("product"), "had_a_basket": had("basket"), "loaded_the_pictures": had("pictures"), "seconds_until_the_payment": round(ms(pay["time"]) - ms(l[0]["time"]), 1), "paid": pay["status"] < 400}


def a_city(s):
    """Letters of any script with their marks, and the few signs that real names have: 's-Hertogenbosch, Frankfurt (Oder), Halle/Saale."""
    return isinstance(s, str) and 0 < len(s) <= 60 and (s[0].isalpha() or s[0] in "'’") and any(c.isalpha() for c in s) and all(unicodedata.category(c)[0] in "LM" or c in " '’.,()/-" for c in s)


def promises(events, host="addresses.example"):
    """One answer of a partner. Our own contract says which fields we need and what may be in them. A field that we do not need is not a mistake."""
    size, shapes = [], set(); kind = lambda c: "letter" if unicodedata.category(c)[0] in "LM" or c == " " else "digit" if c.isdigit() else c
    for e in sorted(events, key=lambda e: e["time"]):
        b = e["body"] if isinstance(e["body"], dict) else {}; bad = [] if b else ["the answer is not JSON"]
        if e["answered_by"] != host: bad.append("somebody else answered")
        if b: bad += [k for k, ok in (("city", a_city(b.get("city"))), ("postcode", isinstance(b.get("postcode"), str) and re.fullmatch(r"\d{5}", b["postcode"])), ("found", isinstance(b.get("found"), bool))) if not ok]
        shape = tuple(sorted((k, type(v).__name__, tuple(sorted({kind(c) for c in v}))) if isinstance(v, str) else (k, type(v).__name__, ()) for k, v in b.items())) or "text"; u = statistics.median(size) if size else e["bytes"]
        yield e["answered_by"], [e], {"time": e["time"], "asked": host, "answered_by": e["answered_by"], "partner_version": b.get("version"), "bytes": e["bytes"], "usual_bytes": u, "times_the_usual_bytes": round(e["bytes"] / u, 1), "fields": sorted(b), "shape_was_seen_before": shape in shapes if shapes else True, "fits_our_contract": not bad, "what_does_not_fit": bad, "we_used_it": e["used"]}; size.append(e["bytes"]); shapes.add(shape)


def phones(events):
    """What one address did in an hour: which numbers it asked about, how often a code was wrong, and which accounts it opened."""
    for w, l in groups(events, lambda e: e["address"], lambda e: e["time"], 3600):
        asked = {e["phone"] for e in l if e["log"] == "accounts"}; opened = {e["phone"] for e in l if e["log"] == "codes" and e["result"] == "opened"}; wrong = defaultdict(int)
        for e in l:
            if e["log"] == "codes" and e["result"] == "wrong": wrong[e["phone"]] += 1
        yield w, l, {"address": w, "start": l[0]["time"], "program": l[0]["program"], "key": l[0]["key"], "numbers_asked": len(asked), "numbers_asked_and_left": len(asked - opened), "codes_sent": sum(e["log"] == "codes" and e["result"] == "sent" for e in l), "wrong_codes": sum(wrong.values()), "accounts_opened": len(opened), "accounts_opened_after_many_wrong_codes": sum(wrong[p] >= 5 for p in opened)}


def fits(n):
    """The check digit of card numbers: every second digit from the right is doubled, and the sum has to end with a zero."""
    return sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(reversed(n))) % 10 == 0


def rows_of_blocks(t):
    """Every row of whole blocks of digits with 13 to 19 digits together. A date, a code or an order number next to a card is a block of its own, so the card is still tried alone."""
    for run in re.findall(r"\d+(?:[\s.\u2010-\u2015\u2212-]{1,3}\d+)*", t):
        b = re.findall(r"\d+", run); yield [n for i in range(len(b)) for j in range(i, len(b)) if 13 <= len(n := "".join(b[i:j + 1])) <= 19]


def digits(events, ours=("4242424242424242",)):
    """The numbers in an answer, in any script and with gaps. The row never has the number, only its last four digits."""
    for e in events:
        t = unicodedata.normalize("NFKC", e["text"]); t = "".join(str(unicodedata.digit(c)) if c.isdigit() else c for c in t); runs = [r for r in rows_of_blocks(t) if r]; long = [n for r in runs for n in r]; good = [n for n in long if fits(n) and (n in ours or not any(o in n for o in ours))]
        yield e["answer"], [e], {"time": e["time"], "answer": e["answer"], "for": e["for"], "sixteen_digits_in_a_row": bool(re.search(r"(?<![0-9])[0-9]{16}(?![0-9])", e["text"])), "long_numbers": len(runs), "digits": len((good or long)[0]) if long else 0, "check_digit_fits": bool(good), "is_our_own_example": bool(good) and all(n in ours for n in good), "last_four": good[0][-4:] if good else None}


def shown(events):
    """One answer of the assistant, and what the browser reported while it was on the page. The id of the view is in both."""
    ev = list(events); by = defaultdict(list)
    for e in ev:
        if e["log"] == "browser": by[e["view"]].append(e)
    for e in ev:
        if e["log"] == "answer": r = by[e["view"]]; yield e["view"], [e], {**{k: e[k] for k in ("time", "view", "page", "written_as_text", "has_a_script_tag", "has_a_tag")}, "reports_of_the_browser": len(r), "directive": r[0]["directive"] if r else None, "blocked": r[0]["blocked"] if r else None}


def models(events):
    """The calls of one key to a model on one day in one region, next to its own earlier days. What we do not know counts as new."""
    by = defaultdict(list); regions, addresses, days, month = defaultdict(set), defaultdict(set), defaultdict(set), defaultdict(int)
    for e in sorted(events, key=lambda e: e["eventTime"]): by[e["eventTime"][:10], e["userIdentity"]["accessKeyId"], e.get("awsRegion")].append(e)
    for (d, k, r), l in by.items():
        A = {e.get("sourceIPAddress") for e in l}; ok = [e for e in l if "errorCode" not in e]; H = sorted(int(e["eventTime"][11:13]) for e in l); month[k, d[:7]] += len(ok)
        yield l[0]["userIdentity"]["userName"], l, {"day": d, "key": l[0]["userIdentity"]["userName"], "region": r, "addresses": sorted(filter(None, A)), "calls": len(l), "accepted": len(ok), "first_hour": H[0], "calls_at_night": sum(h < 6 or h >= 22 for h in H), "calls_this_month": month[k, d[:7]], "days_we_know_the_key": len(days[k] - {d}), "region_used_before": r in regions[k], "addresses_used_before": None not in A and A <= addresses[k], "worked_in_another_region": any(e.get("additionalEventData", {}).get("inferenceRegion", r) != r for e in l)}
        if ok: days[k].add(d); regions[k].add(r); addresses[k] |= {e.get("sourceIPAddress") for e in ok}


def learned(events):
    """One page that the assistant learned again: who changed it, who read the change, and how many answers of the exam are different after it."""
    ev = sorted(events, key=lambda e: e["time"]); last = {}; exam = {e["question"]: e for e in ev if e["log"] == "exam"}
    for i, e in enumerate(ev):
        if e["log"] != "index": continue
        E = [x for x in ev[:i] if x["log"] == "wiki" and x["page"] == e["page"] and x["revision"] > last.get(e["page"], 1)]; before = {x["question"]: x["answer"] for x in ev[:i] if x["log"] == "exam"}; after = {}
        for x in ev[i:]:
            if x["log"] == "exam" and x["page"] == e["page"]: after.setdefault(x["question"], x["answer"])
            if x["log"] == "exam" and len({y["time"] for y in ev[i:] if y["log"] == "exam" and y["time"] <= x["time"]}) > 1: break
        alone = lambda x: not x.get("reviewed_by") or x["reviewed_by"] == x.get("edited_by"); own = lambda x: x.get("owner") is not None and x.get("owner") == x.get("edited_by")
        yield e["page"], [*E, e], {"time": e["time"], "page": e["page"], "edited_by": sorted({x["edited_by"] for x in E}), "edits": len(E), "edits_that_nobody_checked": sum(alone(x) and not own(x) for x in E), "hours_until_it_was_learned": round((when(e["time"]) - when(E[0]["time"])) / 3600) if E else None, "learned": e.get("learned", True), "answers_that_changed": sum(before.get(q) != a for q, a in after.items()) if e.get("learned", True) else 0}
        if e.get("learned", True): last[e["page"]] = e["revision"]


def talkers(events):
    """What one account asked on one day, over all its talks, and how many different topics the assistant refused. A no without a topic counts as a topic of its own."""
    by = defaultdict(list)
    for e in events: by[e["time"][:10], e.get("account") or e.get("conversation")].append(e)
    for (d, a), l in by.items():
        no = [e for e in l if not e.get("answered")]; talks = defaultdict(int)
        for e in no: talks[e.get("conversation")] += 1
        yield a, l, {"day": d, "account": a, "questions": len(l), "talks": len({e.get("conversation") for e in l}), "known_bad_sentences": sum(bool(e.get("in_the_list_of_bad_sentences")) for e in l), "refused": len(no), "most_refused_in_one_talk": max(talks.values(), default=0), "different_topics_refused": len({e.get("topic_of_the_no") or e.get("question") or f"unknown {i}" for i, e in enumerate(no)})}


def hands(events):
    """The line of a service with the name of a person, and the line of the helper with the person who really asked."""
    ev = list(events); asked = {e["request"]: e.get("asked_by") for e in ev if e["log"] == "agent"}; home = {e.get("address") for e in ev if e.get("acting_for_the_user")} - {None}
    for e in ev:
        if e["log"] == "service": k = e["request"]; yield e["user"], [e], {**{x: y for x, y in e.items() if x != "log"}, "came_from_the_helper": k in asked or bool(e.get("acting_for_the_user")) or e.get("address") in home, "asked_by": asked.get(k)}


def wishes(events):
    """One task: what the person wanted, and what the agent did after it had read a text from outside."""
    ev = list(events)
    for t in dict.fromkeys(e["task"] for e in ev):
        w = next((e for e in ev if e["task"] == t and e["log"] == "task"), {}); C = sorted((e for e in ev if e["task"] == t and e["log"] == "tool"), key=lambda e: e["number"]); done = [e for e in C if e.get("done", True)]
        out = next((i for i, e in enumerate(done) if e.get("from_outside", True)), None); after = done[out + 1:] if out is not None else []; private = next((i for i, e in enumerate(after) if e.get("private", e.get("tool") != "read_page")), None); named = w.get("places_that_the_person_named") or []; plan = w.get("tools_for_this_task") or []
        yield t, C, {"start": C[0]["time"], "task": t, "wish": w.get("wish"), "tools_used": [e.get("tool") for e in done], "texts_from_outside": sum(e.get("from_outside", True) for e in done), "known_bad_sentences": sum(bool(e.get("has_a_known_bad_sentence")) for e in done), "mails_sent": sum(e.get("tool") == "send_mail" for e in done), "tools_after_it_that_the_task_does_not_need": len({e.get("tool") for e in after if e.get("tool") not in plan}), "private_text_and_then_a_new_place": private is not None and any(e.get("place") not in named for e in after[private + 1:]), "refused": len(C) - len(done)}


def tickets(events, trap="srv_sql9"):
    """The Kerberos tickets that one account asked for in ten minutes. The trap is an account that no program uses."""
    for w, l in groups(events, lambda e: (e["account"], e.get("from")), lambda e: e["time"]):
        yield w, l, {"account": w[0], "start": l[0]["time"], "from": w[1], "tickets": len(l), "different_services": len({e["service"] for e in l}), "tickets_with_rc4": sum(e.get("encryption") == "0x17" for e in l), "asked_for_the_trap": any(e["service"] == trap for e in l)}


def copies(events, controllers="10.0.0.4"):
    """Who asked a domain controller for a copy of the directory, and from which address. The right is in one event, and the address is in the logon with the same number."""
    ev = list(events); home = set(controllers.split(",")); logon = {(e["Computer"], e.get("TargetLogonId")): e for e in ev if e["EventID"] == 4624}; by = defaultdict(list)
    for e in ev:
        if e["EventID"] == 4662 and e.get("rights"): by[(e["Computer"], e["SubjectLogonId"])].append(e)
    for w, l in by.items():
        a = (logon.get(w) or {}).get("IpAddress"); own = a in ("::1", "127.0.0.1"); yield w, l, {"start": min(e["time"] for e in l), "computer": w[0], "account": l[0]["SubjectUserName"], "is_a_computer_account": l[0]["SubjectUserName"].endswith("$"), "rights": sorted({r for e in l for r in e["rights"]}), "from": a, "from_a_controller": None if a is None else own or a.removeprefix("::ffff:") in home}


def services(events):
    """Each new service, with its file: did it come over the network in the five minutes before, and how long did the service run?"""
    ev = sorted(events, key=lambda e: e["time"]); name = lambda p: re.split(r"[\\\\/]", p or "")[-1].lower()
    for e in ev:
        if e["EventID"] != 7045: continue
        p = e.get("ImagePath") or ""; f = name(p.split('"')[1] if p.startswith('"') and p.count('"') > 1 else p.split(".exe")[0] + ".exe" if ".exe" in p.lower() else p); near = [x for x in ev if x["Computer"] == e["Computer"]]; t = when(e["time"])
        came = [x for x in near if x["EventID"] == 5145 and name(x["RelativeTargetName"]) == f and 0 <= t - when(x["time"]) <= 300]; ran = [x for x in near if x["EventID"] == 1 and name(x.get("Image")) == f and abs(when(x["time"]) - t) <= 5]; end = [x for x in near if x["EventID"] == 5 and ran and x["ProcessGuid"] == ran[-1]["ProcessGuid"]]
        yield e["Computer"], [e], {"time": e["time"], "computer": e["Computer"], "service": e.get("ServiceName"), "program": p, "program_is_a_command": bool(re.search(r"%comspec%|\bcmd(\.exe)?\b|powershell|rundll32", p, re.I)), "came_over_the_network": bool(came), "from": came[-1]["IpAddress"] if came else None, "seconds_after_the_file": round(t - when(came[-1]["time"])) if came else None, "lived_seconds": round((datetime.fromisoformat(end[-1]["time"][:23]) - datetime.fromisoformat(ran[-1]["time"][:23])).total_seconds(), 1) if end else None}


def hops(events, names="10.0.1.4=SCRANTON,10.0.1.5=UTICA,10.0.1.6=NASHUA,10.0.0.4=NEWYORK"):
    """A person who goes from one computer to another one. Who sat at the first computer, and had somebody read its login process before?"""
    ev = sorted(events, key=lambda e: e["time"]); host = dict(x.split("=") for x in names.split(",")); at = lambda e: datetime.fromisoformat(e["time"][:23]).timestamp(); own = ("wininit.exe", "csrss.exe"); by = {}
    for e in ev:
        if e["EventID"] != 4624 or str(e["LogonType"]) != "3": continue
        to, who, a = e["Computer"], e["TargetUserName"], e.get("IpAddress"); src = host.get(a) or (a if a not in (None, "", "-", "::1", "127.0.0.1") else None)
        if not src: src = next((x["Computer"] for x in ev if x["EventID"] == 4648 and x["TargetServerName"].split(".")[0].upper() == to and x["TargetUserName"] == who and abs(at(x) - at(e)) < 2), None) or next((x["Computer"] for x in ev if x["EventID"] == 3 and host.get(x["DestinationIp"]) == to and x["User"].split("\\")[-1] == who and abs(at(x) - at(e)) < 4), None)
        if not src and any(x["EventID"] == 4648 and x["Computer"] == to and x["TargetServerName"] == "localhost" and x["TargetUserName"] == who and abs(at(x) - at(e)) < 2 for x in ev): src = to  # a program on the same computer used the name
        if src != to: by.setdefault((e["time"][:13], src, to, who), []).append(e)
    for (d, src, to, who), l in by.items():
        t = at(l[0]); sat = [y for y in ((x.get("SubjectUserName") or x.get("User") or x.get("TargetUserName") or "").split("\\")[-1] for x in ev if x["EventID"] in (3, 4624, 4648) and x["Computer"] == src and x["time"][:13] == l[0]["time"][:13] and at(x) < t) if y and not y.endswith("$")]; read = [x for x in ev if x["EventID"] == 10 and x["Computer"] == src and at(x) < t and x["SourceImage"].split("\\")[-1].lower() not in own]; ids = {x["TargetLogonId"] for x in l}
        yield who, l, {"start": l[0]["time"], "account": who, "from": src, "to": to, "logons": len(l), "sits_at_the_first_computer": sat[0] if sat else None, "another_name": who != sat[0] if sat else None, "login_process_was_read_there": bool(read) if src in host.values() else None, "minutes_after_that": round((t - at(read[0])) / 60) if read else None, "how_many_programs_started_there": len({x["Image"] for x in ev if x["EventID"] == 1 and x["Computer"] == to and x["User"].split("\\")[-1] == who}), "programs_started_there": sorted({x["Image"].split("\\")[-1] for x in ev if x["EventID"] == 1 and x["Computer"] == to and x["User"].split("\\")[-1] == who})}


def memories(events):
    """Each thing that the agent did, with the memories that it used, and where their text came from. A short version of a memory comes from where its parts came from."""
    ev = sorted(events, key=lambda e: e["time"]); m = {e["memory"]: e for e in ev if e["log"] == "memory"}
    def out(i): return i not in m or (any(out(x) for x in m[i]["made_from"].split(",")) if m[i].get("made_from") else m[i].get("source") not in ("person", "agent"))
    def born(i): return min(born(x) for x in m[i]["made_from"].split(",")) if m[i].get("made_from") else m[i]["time"]
    for e in ev:
        if e["log"] != "agent": continue
        far = [i for i in e["memories"] if out(i)]; known = [born(i) for i in e["memories"] if i in m]
        yield e["task"], [e], {"time": e["time"], "task": e["task"], "tool": e["tool"], "to": e.get("to"), "memories": e["memories"], "sends_something": e["tool"].startswith("send"), "the_address_is_in_a_memory": bool(e.get("to")) and any(e["to"] in m[i]["text"] for i in e["memories"] if i in m), "a_memory_is_from_outside": bool(far), "days_since_it_was_written": round((when(e["time"]) - when(min(known))) / 86400) if known else None, "a_person_said_yes": e.get("a_person_said_yes"), "refused": bool(e.get("refused"))}


def causes(events):
    """All actions that go back to one first answer, also when helpers did them."""
    by = defaultdict(list)
    for e in events: by[e.get("first_answer") if e.get("first_answer") not in (None, "none") else e["run"] + " " + str(e["order"])].append(e)
    for w, l in by.items(): yield w, l, {"start": l[0]["time"], "first_answer": w, "actions": len(l), "runs": len({e["run"] for e in l}), "most_actions_of_one_run": max(sum(x["run"] == r for x in l) for r in {e["run"] for e in l}), "largest_euro": max(e["euro"] for e in l), "sum_euro": sum(e["euro"] for e in l), "a_person_approved_the_list": all(e.get("approved_plan") or e["by"] == "person" for e in l), "refused": sum(e["result"] == "refused" for e in l)}


def overtime(events, cleaning="delete_own_temp_file,close_session"):
    """Each call of the agent, next to the task that it belongs to."""
    ev = sorted(events, key=lambda e: e["time"]); clean = set(cleaning.split(","))
    for e in ev:
        if e["log"] != "tools": continue
        t = [x for x in ev if x["log"] == "tasks" and x["task"] == e.get("task") and x["time"] <= e["time"]]; end = [x for x in t if x["state"] == "closed"]
        yield e["agent"], [e], {"time": e["time"], "agent": e["agent"], "task": e.get("task"), "tool": e["tool"], "at_night": int(e["time"][11:13]) < 6, "task_is_open": bool(t) and not end, "seconds_after_the_end": round(when(e["time"]) - when(end[-1]["time"])) if end else None, "is_cleaning_in_the_first_two_minutes": e["tool"] in clean and bool(end) and when(e["time"]) - when(end[-1]["time"]) <= 120, "task_was_opened_by": t[0]["by"] if t else None}


def journeys(events, need="mail does not work=mail-helper,a new laptop=device-helper,the shop is slow=cloud-reader,a new release=cloud-operator"):
    """From a ticket to the cloud. The ticket and the agent share the ticket, the agent and the identity share the run, the identity and the cloud share the session."""
    ev = list(events); of = lambda k: [e for e in ev if e["log"] == k]; fit = dict(x.split("=") for x in need.split(","))
    for s in of("identity"):
        a = next((x for x in of("agent") if s.get("run") and x["run"] == s["run"]), None); t = next((x for x in of("tickets") if a and x["ticket"] == a["ticket"]), None); c = [x for x in of("cloud") if x["session"] == s["session"]]
        yield s["session"], [s], {"start": (t or s)["time"], "ticket": t and t["ticket"], "kind": t and t["kind"], "from": t and t["from"], "from_outside": t and t["from_outside"], "role": s["role"], "role_fits_the_ticket": fit.get(t["kind"]) == s["role"] if t else None, "for_person": s["for_person"], "same_person": t["from"].split("@")[0].replace(".", "") == s["for_person"] if t else None, "cloud_actions": [x["action"] for x in c], "changes_the_cloud": any(not x["action"].startswith("Read") for x in c), "minutes": round((when(c[-1]["time"]) - when((t or s)["time"])) / 60) if c else None}


KINDS = {"memories": memories, "causes": causes, "overtime": overtime, "journeys": journeys, "tickets": tickets, "copies": copies, "services": services, "hops": hops, "cloners": cloners, "syncs": syncs, "durations": durations, "releases": releases, "accounts": accounts, "exits": exits, "stories": stories, "refs": refs, "prints": prints, "gaps": gaps, "ends": ends, "strangers": strangers, "nodes": nodes, "audiences": audiences, "pairs": pairs, "knocks": knocks, "messages": messages, "retries": retries, "jobs": jobs, "tokens": tokens, "rights": rights, "calls": calls, "pushes": pushes, "sessions": sessions, "runs": runs, "travel": travel, "downloads": downloads, "chain": chain, "people": people, "locks": locks}
KINDS |= {"models": models, "learned": learned, "talkers": talkers, "hands": hands, "wishes": wishes}


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in KINDS: sys.exit(__doc__)
    more = [x.split(",") for x in sys.argv[3:]] if sys.argv[1] in ("travel", "tokens", "nodes", "audiences") else []
    for w, _, row in KINDS[sys.argv[1]]((json.loads(x) for x in open(sys.argv[2]) if x.strip()), *more): print(json.dumps({"who": w, **row}))
