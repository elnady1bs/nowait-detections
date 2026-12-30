#!/usr/bin/env python3
"""Cuts the evidence of cases 94 to 100 out of public recordings. It runs nothing and changes no value except where the page says so. At the end make_rows.py makes the rows.

  python3 catch/cut_windows_sets.py DOWNLOADS

DOWNLOADS holds two folders. splunk/ has files of github.com/splunk/attack_data (Apache 2.0), with the path below datasets/attack_techniques and "__" in the place of each "/".
otrf/ has the unpacked JSON files of github.com/OTRF/Security-Datasets (MIT), each in a folder with the name of its zip file. The commits are in pack.json."""
import collections, html, json, pathlib, re, sys
import xml.etree.ElementTree as ET
from datetime import datetime
import make_rows
HERE = pathlib.Path(__file__).resolve().parent; NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SHORT = {"Account Name": "SubjectUserName", "Logon ID": "SubjectLogonId", "Service Name": "ServiceName", "Service File Name": "ImagePath", "Task Name": "TaskName", "Client Address": "IpAddress", "Ticket Encryption Type": "TicketEncryptionType", "Process Command Line": "CommandLine"}


def splunk(p):
    """Two forms of a Windows event: XML, or the text that the Splunk forwarder writes."""
    t = p.read_text(errors="replace")
    if "<Event xmlns" in t[:3000]:
        for m in re.finditer(r"<Event xmlns.*?</Event>", t, re.S):
            try: r = ET.fromstring(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", m[0]))
            except ET.ParseError: continue
            s = r.find(NS + "System"); e = {"EventID": int(s.findtext(NS + "EventID")), "Computer": s.findtext(NS + "Computer"), "time": s.find(NS + "TimeCreated").get("SystemTime"), "Channel": s.findtext(NS + "Channel") or "", "record": s.findtext(NS + "EventRecordID")}
            e.update({d.get("Name"): d.text or "" for d in r.iter(NS + "Data") if d.get("Name")}); u = r.find(NS + "UserData")
            if u is not None: e.update({x.tag.split("}")[-1]: x.text for x in u.iter() if x.text and x.text.strip()})
            yield e
        return
    for b in re.split(r"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M)", t):
        if "EventCode=" not in b: continue
        g = lambda k: (re.search(rf"(?m)^{k}=(.*)$", b) or ["", ""])[1].strip(); body = b[b.find("Message=") + 8:]
        e = {"EventID": int(g("EventCode")), "Computer": g("ComputerName"), "time": datetime.strptime(b.split("\n")[0].strip(), "%m/%d/%Y %I:%M:%S %p").isoformat() + "Z", "Channel": g("LogName"), "record": g("RecordNumber"), "Message": body.split("\n")[0].strip(), "TaskContent": body if "<Task" in body else ""}
        for m in re.finditer(r"(?m)^\s*([A-Z][\w ]+):[ \t]+(\S.*)$", body):
            if m[1] in SHORT: e.setdefault(SHORT[m[1]], m[2].strip())
        yield e


def otrf(folder):
    for p in sorted(folder.glob("*.json")):
        with p.open(errors="replace") as f:
            for l in f:
                try: e = json.loads(l)
                except ValueError: continue
                t = str(e.get("@timestamp") or e.get("TimeCreated") or e.get("EventTime")).replace(" ", "T"); e["time"] = t if t.endswith("Z") else t + "Z"; e["Computer"] = e.get("Hostname") or e.get("Computer"); e["sysmon"] = "Sysmon" in (e.get("Channel") or "") + (e.get("SourceName") or ""); yield e


ROWS = collections.defaultdict(list)
def put(case, what, e, *fields, **more): ROWS[case].append((what, {k: v for k, v in {"time": e["time"], **{f: e[f] for f in fields if e.get(f) not in (None, "")}, **more}.items() if v is not None}))
def save(case, folder, name, pre, order=None):
    d = HERE / folder / "events"; d.mkdir(parents=True, exist_ok=True); r = sorted(ROWS[case], key=order or (lambda x: 0))
    (d / name).write_text("".join(json.dumps({"id": f"{pre}{i}", "what": w, "event": e}, separators=(",", ":"), ensure_ascii=False) + "\n" for i, (w, e) in enumerate(r, 1))); print(folder, name, dict(collections.Counter(w for w, _ in r)))
last = lambda p: (p or "").replace("/", "\\").split("\\")[-1]


def case_94(S, O):
    for f in ("T1070.001__atomic_red_team__windows-security.log", "T1070.001__atomic_red_team__windows-system.log", "T1070.001__windows_event_log_cleared__windows-security.log", "T1070.001__windows_event_log_cleared__windows-system.log"):
        for e in splunk(S / f):
            if e["EventID"] in (1102, 104): put(94, "the attack test clears the Security log" if e["EventID"] == 1102 else "the attack test clears another log, and the line has a name" if e.get("SubjectUserName") else "the attack test clears another log", e, "EventID", "Channel", "Computer", "SubjectUserName", cleared="Security" if e["EventID"] == 1102 else e.get("Channel_") or (re.search(r"^The (.*) log file", e.get("Message", "")) or ["", None])[1])
    for f in ("T1070.001__atomic_red_team__windows-sysmon.log", "T1070.001__ssa_wevtutil__clear_evt.log", "T1070.001__windows_pwh_log_cleared__wevtutil_clear_log.log"):
        for e in splunk(S / f):
            c = e.get("CommandLine") or ""
            if e["EventID"] == 1 and re.search(r"wevtutil(\.exe)?\"?\s+cl", c, re.I) and last(e.get("Image")).lower() == "wevtutil.exe": put("94 commands", "the command that clears a log, seen as a program", e, "EventID", "Computer", "Image", "User", CommandLine="wevtutil [left out]", clears_a_log=True)
    for d in sorted(x for x in O.iterdir() if not x.name.startswith("apt29")):
        for e in otrf(d):
            if e.get("EventID") in (1102, 104) and not e["sysmon"]: put(94, "the researchers clear a log before they record", e, "EventID", "Channel", "Computer", "SubjectUserName", cleared="Security" if e["EventID"] == 1102 else None, recording=d.name)
    save(94, "094-log-said-it-was-empty", "cleared.jsonl", "l"); save("94 commands", "094-log-said-it-was-empty", "commands.jsonl", "w")


# One task of the attack test had the name of a website for adults. The name is ours, everything else is recorded.
NAMES = {"\\Pornhub": "\\VideoSite"}
def case_95(S, O):
    def task(e):
        c = html.unescape(html.unescape(e.get("TaskContent") or "")); m = re.findall(r"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", c, re.S)
        l = re.search(r"<Actions\b.*?</Actions>", c, re.S); many = len(re.findall(r"<(?:Exec|ComHandler|SendEmail|ShowMessage)\b", l[0])) if l else None  # all four kinds of actions. A list without its end is not counted
        return (m[0][0].strip().strip('"'), m[0][1].strip(), many) if m else (None, None, many)
    def add(e, mine, where):
        p, a, many = task(e); n = NAMES.get(e.get("TaskName"), e.get("TaskName", "")); q = (p or "").lower(); honest = mine(n, q)
        if honest: what = "a product makes a task, and the recording ends before its program" if not p else "a product updates itself from the folder of the user" if "localappdata" in q or "\\appdata\\" in q else "a product makes a task for itself"
        elif re.search(r"(powershell|cmd|cmd\.exe)(\.exe)?$", q): what = "the attack test starts a shell"
        elif re.search(r"mshta|wmic|rundll32|regsvr32|explorer\.exe$", q): what = "the attack test lets a Windows tool open its file"
        elif "\\" in q: what = "the attack test starts a program from an odd folder"
        else: what = "the attack test starts the calculator, without a folder"
        put(95, what, {**e, "TaskName": n}, "EventID", "Computer", "TaskName", "SubjectUserName", Command=p, Arguments=a if a == "/NOUACCHECK" else None, has_arguments=bool(a) if p else None, actions=many, recording=where)
    good = lambda n, q: bool(re.search(r"^\\(Microsoft\\(Office|VisualStudio)|MicrosoftEdge|OneDrive|Mozilla|npcap|aurora|CreateExplorerShell|Microsoft\\Windows\\UpdateOrchestrator)", n))
    seen = set()
    for p in sorted(S.glob("T1053.005__*")):
        if "sysmon" in p.name: continue
        for e in splunk(p):
            k = (e["Computer"], e.get("TaskName"), e["time"][:16])
            if e["EventID"] == 4698 and k not in seen: seen.add(k); add(e, good, p.name.rsplit("__", 1)[0].replace("__", "/"))
    for d in ("empire_schtasks_creation_execution_elevated_user", "empire_schtasks_creation_standard_user", "schtask_create", "apt29_evals_day2_manual"):
        for e in otrf(O / d):
            if e.get("EventID") == 4698 and not e["sysmon"]: add(e, good, d)
    save(95, "095-task-that-wakes-at-three", "tasks.jsonl", "t")


def case_96(S, O):
    TOOL = {"procdump.exe": "a signed tool of Microsoft writes the dump", "procdump64.exe": "a signed tool of Microsoft writes the dump", "taskmgr.exe": "the task manager writes the dump", "rundll32.exe": "a part of Windows writes the dump"}; n = collections.Counter()
    for d in sorted(x for x in O.iterdir() if re.search("lsass|logonpasswords|apt29", x.name)):
        for e in otrf(d):
            if e.get("EventID") != 10 or not e["sysmon"] or last(e.get("TargetImage")).lower() != "lsass.exe": continue
            who = last(e["SourceImage"]).lower(); m = int(e["GrantedAccess"], 16); reads = bool(m & 0x10); k = (d.name, who, m)
            n[k] += 1
            if n[k] > 10: continue
            if who in ("csrss.exe", "wininit.exe") and reads: what = "Windows itself opens it with full rights"
            elif who == "wmiprvse.exe" and reads: what = "the WMI program of Windows may read it, and we do not know who asked"
            elif who == "svchost.exe" and reads: what = "a thief inside a process of Windows reads it"
            elif who in TOOL: what = TOOL[who] if reads else "the same tool only looks"
            elif who in ("csrss.exe", "wininit.exe", "wmiprvse.exe", "svchost.exe", "services.exe", "tasklist.exe", "vboxservice.exe", "compattelrunner.exe", "antimalwareconfig.exe", "windowsazuretelemetryservice.exe"): what = "a program asks how it is, and reads nothing"
            else: what = "a tool of a thief reads it" if reads else "a tool of a thief only looks"
            put(96, what, e, "Computer", "SourceImage", "TargetImage", "GrantedAccess", recording=d.name)
    save(96, "096-dump-with-every-login", "opened.jsonl", "d", lambda x: "Windows itself" in x[0] or "WMI program" in x[0] or "asks how" in x[0])


def ticket(e): return {"account": (e.get("TargetUserName") or e.get("SubjectUserName") or "").split("@")[0], "service": e.get("ServiceName"), "encryption": e.get("TicketEncryptionType"), "from": e.get("IpAddress")}
def case_97(S, O):
    roast = []; ids = set()
    for e in splunk(S / "T1558.003__rubeus__windows-security.log"):
        if e["EventID"] == 4769: roast.append(e); put(97, "a list of all service accounts, in two seconds", e, **ticket(e))
    for f, w in (("T1558.003__kerberoasting_spn_request_with_rc4_encryption__windows-xml.log", "only one service account"), ("T1558.003__unusual_number_of_kerberos_service_tickets_requested__windows-xml.log", "an ordinary ticket in a test domain that still gives RC4")):
        for e in splunk(S / f):
            if e["EventID"] == 4769 and (w != "an ordinary ticket in a test domain that still gives RC4" or e["ServiceName"] == "krbtgt") and e["record"] not in ids: ids.add(e["record"]); put(97, w, e, **ticket(e))
    for f in ("T1053.005__taskschedule__windows-security.log", "T1569.002__atomic_red_team__windows-security.log", "T1021.002__atomic_red_team__windows-security.log"):
        k = 0
        for e in splunk(S / f):
            if e["EventID"] == 4769 and k < 60: k += 1; put(97, "ordinary tickets, with AES", e, **ticket(e))
    # The next two are the recorded tickets, changed by us. All thirty: the encryption and the day. Five of them: only the day, one for each.
    for e in roast: put(97, "the same list, with AES", {**e, "time": e["time"].replace("2022-02-11", "2022-03-11")}, **{**ticket(e), "encryption": "0x12"})
    for i, e in enumerate([x for x in roast if x["ServiceName"] in ("srv_sql9", "srv_http1", "srv_smb1", "srv_smb2", "srv_http2")]): put(97, "the same list, one account each day", {**e, "time": f"2022-04-{11 + i}T19:29:07Z"}, **ticket(e))
    save(97, "097-list-of-service-tickets", "tickets.jsonl", "k")


GET, ALL = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
def case_98(S, O):
    def feed(L, attack):
        L = list(L); logon = {e.get("TargetLogonId"): e for e in L if e.get("EventID") == 4624 and e.get("TargetLogonId")}; used = {}
        for e in L:
            if e.get("EventID") != 4662 or e.get("sysmon"): continue
            p = (e.get("Properties") or "").lower(); r = [n for n, g in (("get changes", GET), ("get changes all", ALL)) if g in p]; w = attack if r or attack.startswith("the thief") else "somebody reads an ordinary object"
            put(98, w, e, "EventID", "Computer", "SubjectUserName", "SubjectLogonId", "AccessMask", rights=r); used[e.get("SubjectLogonId")] = 1
        for i in used:
            if i in logon: e = logon[i]; put(98, attack, e, "EventID", "Computer", "TargetUserName", "TargetLogonId", "IpAddress", "LogonType", "AuthenticationPackageName")
    feed(splunk(S / "T1003.006__mimikatz__xml-windows-security.log"), "the thief copies with the account of an administrator"); feed(splunk(S / "T1003.006__impacket__windows-security-xml.log"), "the thief copies with the account of a domain controller")
    feed(otrf(O / "covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges"), "the thief copies from the computer of a user"); feed(otrf(O / "empire_dcsync_dcerpc_drsuapi_DsGetNCChanges"), "the thief copies from the computer of a user")
    feed(otrf(O / "apt29_evals_day1_manual"), "a domain controller talks to itself"); feed(otrf(O / "apt29_evals_day2_manual"), "a domain controller talks to itself")
    save(98, "098-replication-nobody-planned", "copies.jsonl", "c")


def case_99(S, O):
    seen = set()
    def add(e, what, **k): put(99, what, {**e, "ImagePath": re.sub(r"(powershell(\.exe)?).*", r"\1 [left out]", e.get("ImagePath") or "", flags=re.I | re.S)}, "EventID", "Computer", "ServiceName", "ImagePath", **k)
    for p in sorted(S.glob("*")):
        if not re.search(r"windows-system\.log|(T1543|T1569).*windows-xml", p.name) or "T1558" in p.name: continue
        for e in splunk(p):
            if e["EventID"] != 7045 or (e["Computer"], e.get("ServiceName"), e["time"]) in seen: continue
            seen.add((e["Computer"], e.get("ServiceName"), e["time"]))
            n, i = e.get("ServiceName", ""), e.get("ImagePath", ""); q = i.lower(); shell = bool(re.search(r"powershell|cmd\.exe|comspec|rundll32", q))
            what = "the attack test runs a command as a service" if shell else "the attack test installs a program from this computer" if re.search(r"\\temp\\|\\users\\|c:\\met|atomicredteam|notepad|mock|\\art", q) else "the attack test uses RemCom, and the log of the share is missing" if "remcom" in q else "a product installs its service"
            add(e, what, recording=p.name.rsplit("__", 1)[0].replace("__", "/"))
    for d, w in (("apt29_evals_day1_manual", "PsExec from another computer"), ("cmd_psexec_lsa_secrets_dump", "PsExec on the same computer"), ("empire_psexec_dcerpc_tcp_svcctl", "a command as a service, from another computer"), ("empire_smbexec_dcerpc_smb_svcctl", "a command as a service, from another computer"), ("metasploit_comsvcs_lsass_memory_dump", "the attack test runs a command as a service"), ("metasploit_logonpasswords_lsass_memory_dump", "the attack test runs a command as a service"), ("empire_schtasks_creation_execution_elevated_user", "a product installs its service")):
        for e in otrf(O / d):
            i = e.get("EventID")
            if i == 7045: add(e, "a thief installs a service on the laptop where he already is" if "javamtsup" in (e.get("ImagePath") or "") else w, recording=d)
            elif i == 5145 and not e["sysmon"] and re.search(r"(ADMIN|C)\$", e.get("ShareName") or "") and re.search(r"\.(exe|dll|bat)$", e.get("RelativeTargetName") or "", re.I) and int(e.get("AccessMask") or "0", 16) & 2: put(99, w, e, "EventID", "Computer", "ShareName", "RelativeTargetName", "IpAddress", "SubjectUserName", "AccessMask", recording=d)
            elif i in (1, 5) and e["sysmon"] and "psexesvc" in (e.get("Image") or "").lower(): put(99, w, e, "EventID", "Computer", "Image", "ProcessGuid", recording=d)
    save(99, "099-service-lived-twenty-seconds", "services.jsonl", "s")


def case_100(S, O):
    for day, d in ((1, "apt29_evals_day1_manual"), (2, "apt29_evals_day2_manual")):
        for e in otrf(O / d):
            i, s = e.get("EventID"), e["sysmon"]; who = e.get("TargetUserName") or ""; host = (e["Computer"] or "").split(".")[0]
            if i == 4624 and not s and str(e.get("LogonType")) in ("3", "10", "2") and re.fullmatch(r"[a-z]+", who): put(100, "a logon", e, "EventID", "TargetUserName", "LogonType", "IpAddress", "TargetLogonId", Computer=host)
            elif i == 4648 and not s and re.fullmatch(r"[a-z]+", who): put(100, "somebody uses another name", e, "EventID", "SubjectUserName", "TargetUserName", "TargetServerName", Computer=host)
            elif i == 10 and s and last(e.get("TargetImage")).lower() == "lsass.exe" and int(e["GrantedAccess"], 16) & 0x10: put(100, "a program reads the login process", e, "EventID", "SourceImage", "TargetImage", "GrantedAccess", Computer=host)
            elif i == 3 and s and str(e.get("DestinationPort")) in ("5985", "445", "3389") and re.search(r"\\[a-z]+$", e.get("User") or ""): put(100, "a connection to another computer", e, "EventID", "User", "SourceIp", "DestinationIp", "DestinationPort", Computer=host)
            elif i == 1 and s and last(e.get("ParentImage")).lower() == "wsmprovhost.exe": put(100, "a program starts through remote control", e, "EventID", "Image", "ParentImage", "User", "LogonId", Computer=host)
            elif i == 7045: put(100, "a new service", e, "EventID", "ServiceName", "ImagePath", Computer=host)
    save(100, "100-laptop-to-the-domain", "two-days.jsonl", "h", lambda x: x[1]["time"])


if __name__ == "__main__":
    at = pathlib.Path(sys.argv[1])
    for c in sys.argv[2:] or map(str, range(94, 101)): print("case", c); globals()[f"case_{c}"](at / "splunk", at / "otrf"); make_rows.make(c)
