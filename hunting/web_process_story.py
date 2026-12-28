#!/usr/bin/env python3
"""Our web program was attacked, or we fear it. Did it only answer, or did somebody work inside it? Reads events of processes, files and connections and tells the story of each server. No network.

  web_process_story.py events.jsonl --own api.example.com --own 10.0.4.0/24

One JSON event in each line, with the field names of Sysmon and Sigma (Image, ParentImage, CommandLine, TargetFilename, DestinationIp, DestinationHostname, Computer, UtcTime), or of Defender (FileName, InitiatingProcessFileName, ...).
--own: the hosts and networks that this program must reach. Without it, each outside address is only a question. The script prints no command lines, because they can hold passwords.
"""
import argparse, ipaddress, json, re, sys

WEB = {"node", "next-server", "bun", "deno", "php-fpm", "nginx", "apache2", "httpd", "java", "gunicorn", "uwsgi", "w3wp", "dotnet", "puma"}
SHELL = {"sh", "bash", "dash", "zsh", "ash", "busybox", "powershell", "pwsh", "cmd", "whoami", "id", "curl", "wget", "nc", "python3", "perl", "base64", "crontab", "ssh-keygen"}
META = {"169.254.169.254", "169.254.170.2", "169.254.170.23", "fd00:ec2::254", "metadata.google.internal", "168.63.129.16"}
KEYS = re.compile(r"(^|/)(\.env(\.[\w.-]+)?|\.aws/credentials|\.config/gcloud/.*|\.azure/.*|\.git-credentials|\.npmrc|id_(rsa|ed25519|ecdsa)|environ|kubernetes\.io/serviceaccount/token)$")
STAY = re.compile(r"(^|/)(authorized_keys2?|\.bashrc|\.profile)$|^/etc/(cron|systemd|ld\.so\.preload|sudoers)|^/var/spool/cron|/systemd/user/")
base = lambda p: re.sub(r"\.exe$", "", re.split(r"[\\/]", p or "")[-1].lower())
base = (lambda f: lambda p: re.match(r"[a-z_-]*[a-z](?:3)?", f(p)).group() if re.match(r"[a-z]", f(p)) else f(p))(base)  # php-fpm8.3 is php-fpm
g = lambda e, *k: next((str(e[x]) for x in k if e.get(x) not in (None, "")), "")


def read(path):
    for l in open(path, encoding="utf-8-sig"):
        try: e = json.loads(l)
        except ValueError: continue
        if isinstance(e, dict): yield e


def own(h, ip, nets, names):
    if h and any(h == n or h.endswith("." + n) for n in names): return True
    try: a = ipaddress.ip_address(ip or h)
    except ValueError: return False
    return a.is_loopback or any(a in n for n in nets)


def stories(events, mine=()):
    nets, names, out = [], [], {}
    for m in mine:
        try: nets.append(ipaddress.ip_network(m))
        except ValueError: names.append(m.lower())
    for e in sorted(events, key=lambda e: g(e, "UtcTime", "Timestamp", "TimeGenerated")):
        img, par = base(g(e, "Image", "FolderPath", "FileName")), base(g(e, "ParentImage", "InitiatingProcessFileName")); f, ip, h = g(e, "TargetFilename").replace("\\", "/"), g(e, "DestinationIp", "RemoteIP"), g(e, "DestinationHostname", "RemoteUrl").lower()
        who = (par or img) if (f or ip or h) and not g(e, "Image") else img; s = out.setdefault(g(e, "Computer", "DeviceName") or "?", {"line": [], "in": False, "keys": [], "stay": [], "cloud": False, "out": set(), "kids": set()})
        say = lambda x: s["line"].append((g(e, "UtcTime", "Timestamp", "TimeGenerated")[:19].replace("T", " "), x))
        if not (f or ip or h):
            if par in WEB and img in SHELL: s["in"] = True; s["kids"].add(img); say(f"{par} started {img}")
        elif who in WEB or who in s["kids"]:
            if f and STAY.search(f): s["stay"].append(f); say(f"{who} wrote {f}")
            elif f and KEYS.search(f): s["keys"].append(f); say(f"{who} opened {f}")
            elif ip in META or h in META: s["cloud"] = True; say(f"{who} asked for the cloud keys of the server")
            elif (ip or h) and not own(h, ip, nets, names): s["out"].add(h or ip); say(f"{who} called {h or ip}, which is not on your list")
    for s in out.values(): s["sure"] = bool(s["stay"] or (s["in"] and (s["keys"] or s["cloud"] or s["out"])) or ((s["keys"] and s["cloud"])))
    return {k: v for k, v in out.items() if v["line"]}


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--own", action="append", default=[]); a = a.parse_args()
    S = stories(read(a.file), a.own)
    for n, s in sorted(S.items(), key=lambda x: -x[1]["sure"]):
        print(f"{'ACT NOW' if s['sure'] else 'ASK    '} {n}")
        for t, x in s["line"][:25]: print(f"  {t}  {x}")
        if len(s["line"]) > 25: print(f"  and {len(s['line']) - 25} more lines")
        if s["sure"]:
            todo = ["take the server out of the traffic, and keep its disk and its logs", "close the old keys: every key that this program could read, not only the ones that you see here"] + ["close the open sessions of its cloud role"] * s["cloud"] + ["build the server new from a clean image, with the patch"] + [f"look on your other servers for {', '.join(dict.fromkeys(s['stay']))} with the same line"] * bool(s["stay"])
            print("  In this order: " + "; ".join(f"{i}. {x}" for i, x in enumerate(todo, 1)) + ".")
    if not S: print("The web programs only answered. That is good news only if process, file and network events of these servers are in the file.")
    sys.exit(1 if any(s["sure"] for s in S.values()) else 0)


if __name__ == "__main__":
    main()
