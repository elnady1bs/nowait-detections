#!/usr/bin/env python3
"""Which tool servers does an AI assistant start on this computer, and can they change without you?
Reads the settings files of known assistants and editors. Starts nothing, contacts nobody, and never prints the value of a key.

  mcp_inventory.py                      this user
  mcp_inventory.py /home/* ~/code       more homes, or folders with repositories
  mcp_inventory.py --json               for a collector
"""
import argparse, json, os, re, sys
from urllib.parse import urlsplit

HOME = [".claude.json", ".cursor/mcp.json", ".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".codex/config.toml", ".copilot/mcp-config.json",
        ".config/Code/User/mcp.json", ".config/Claude/claude_desktop_config.json", "Library/Application Support/Claude/claude_desktop_config.json",
        "Library/Application Support/Code/User/mcp.json", "AppData/Roaming/Claude/claude_desktop_config.json", "AppData/Roaming/Code/User/mcp.json"]
REPO = {".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml"}
SKIP = {"node_modules", ".git", ".venv", "venv", ".cache", "Library", "AppData"}
RUN = {"npx", "uvx", "bunx", "pipx", "dlx", "x"}
VALUE = {"--from", "--with", "--python", "-p", "--package", "--index", "--index-url", "--default-index", "--registry", "--spec"}
EXACT = re.compile(r"(?:==|@)v?\d+\.\d+[\w.+-]*$")


def base(p):
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", re.split(r"[/\\]", str(p))[-1].lower())


def package(cmd, args):
    """The package that a runner fetches, or None when the command is not a runner."""
    words = [str(cmd), *map(str, args)]
    while base(words[0]) in ("cmd", "env", "sudo") and len(words) > 1:  # cmd /c npx ..., env X=1 npx ...
        words = words[1:]
        while len(words) > 1 and (words[0].lower() in ("/c", "/s", "/d") or re.match(r"[A-Za-z_]\w*=", words[0])):
            words = words[1:]
    tool, rest = base(words[0]), words[1:]
    if tool in ("uv", "npm", "pnpm", "yarn", "bun", "pipx"):
        while rest and rest[0] in ("tool", "run", "exec", "dlx", "x"):
            rest = rest[1:]; tool = "npx"
    if tool not in RUN:
        return None
    named = None
    for i, a in enumerate(rest):
        k, _, v = a.partition("=")
        if k in ("--from", "--package", "-p", "--spec"):
            named = v or (rest[i + 1] if i + 1 < len(rest) else "?")
    if named:
        return named
    skip = False
    for a in rest:
        if skip: skip = False
        elif a in VALUE: skip = True
        elif not a.startswith("-"): return a
    return "?"


def judge(s):
    """CHANGES: a new release reaches this computer by itself. FIXED: it cannot. LOOK: a person has to look."""
    if s.get("url") or s.get("serverUrl") or s.get("httpUrl"):
        u = urlsplit(str(s.get("url") or s.get("serverUrl") or s.get("httpUrl")))
        return "CHANGES", "somebody else runs it: " + (u.hostname or "?")  # the address can hold a key, so only the host is shown
    cmd, args = s.get("command"), s.get("args") or []
    if isinstance(cmd, list): cmd, args = (cmd[0] if cmd else ""), cmd[1:]
    if not cmd: return "LOOK", "no command and no address"
    if not args and " " in cmd: cmd, *args = cmd.split()
    if base(cmd) in ("docker", "podman"):
        img = [str(a) for a in args if "@sha256:" in str(a)]
        return ("FIXED", "image by fingerprint") if img else ("CHANGES", "container image without a fingerprint")
    p = package(cmd, args)
    if p is None:
        return "LOOK", "a program on this disk: " + base(cmd)
    if any(str(a).startswith("--exclude-newer") or str(a).startswith("--min-release-age") for a in args) and not EXACT.search(p):
        return "LOOK", f"{p}, waits before it takes a new version"
    return ("FIXED", p) if EXACT.search(p) else ("CHANGES", f"{p}, takes the newest")


def servers(doc):
    """Finds every block of servers, wherever the program put it."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            if k in ("mcpServers", "servers", "mcp_servers", "context_servers") and isinstance(v, dict):
                for n, s in v.items():
                    if isinstance(s, dict) and any(x in s for x in ("command", "url", "serverUrl", "httpUrl")): yield n, s
            else: yield from servers(v)
    elif isinstance(doc, list):
        for v in doc: yield from servers(v)


def load(path):
    if path.endswith(".toml"):
        import tomllib
        with open(path, "rb") as f: return tomllib.load(f)
    t = open(path, encoding="utf-8-sig").read()
    try: return json.loads(t)
    except ValueError:  # comments and a last comma are allowed in editor settings
        t = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", t, flags=re.S)
        return json.loads(re.sub(r'("(?:\\.|[^"\\])*")|,(\s*[}\]])', lambda m: m[1] or m[2], t))


def files(root):
    out = {os.path.join(root, f) for f in HOME if os.path.isfile(os.path.join(root, f))}
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP and (not x.startswith(".") or x in (".vscode", ".cursor", ".gemini", ".codex"))]
        out |= {os.path.join(d, n) for n in names if n in REPO or os.path.basename(d) + "/" + n in REPO}
    return sorted(out)


def look(roots):
    rows = []
    for r in roots:
        for f in files(os.path.expanduser(r)):
            try: found = list(servers(load(f)))
            except (OSError, ValueError) as e: rows.append({"state": "LOOK", "name": "?", "what": f"cannot read the file: {type(e).__name__}", "keys": [], "file": f}); continue
            for n, s in found:
                state, what = judge(s); keys = sorted([*(s.get("env") or {}), *(s.get("headers") or {})])
                rows.append({"state": state, "name": n, "what": what, "keys": keys, "file": f})
    return sorted(rows, key=lambda x: ["CHANGES", "LOOK", "FIXED"].index(x["state"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("roots", nargs="*", default=["~"]); a.add_argument("--json", action="store_true"); a = a.parse_args(); rows = look(a.roots)
    if a.json: return print(json.dumps(rows, indent=1))
    for r in rows:
        print(f"{r['state']:8} {r['name']}: {r['what']}\n         {r['file']}" + (f"\n         gets: {', '.join(r['keys'])}" if r["keys"] else ""))
    print(f"\n{len(rows)} servers, {sum(r['state'] == 'CHANGES' for r in rows)} can change without you. Plugins and extensions can add more, look there too.")


if __name__ == "__main__":
    main()
