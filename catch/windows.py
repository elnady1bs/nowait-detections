#!/usr/bin/env python3
"""Makes one row out of many events. One event cannot answer "how many different things did this key ask?", so the rules of cases 9, 11, 12, 13, 15, 16, 18, 19, 20, 27, 28 and 29 read these rows.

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

A line is one event, as the log writes it. The files in the folders events/ of the packs have two more fields around each event, so take the field event out of them first. A window starts at the first event, not at a round minute."""
import json, math, re, statistics, sys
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


KINDS = {"jobs": jobs, "tokens": tokens, "rights": rights, "calls": calls, "pushes": pushes, "sessions": sessions, "runs": runs, "travel": travel, "downloads": downloads, "chain": chain, "people": people, "locks": locks}
if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in KINDS: sys.exit(__doc__)
    more = [x.split(",") for x in sys.argv[3:]] if sys.argv[1] in ("travel", "tokens") else []
    for w, _, row in KINDS[sys.argv[1]]((json.loads(x) for x in open(sys.argv[2]) if x.strip()), *more): print(json.dumps({"who": w, **row}))
