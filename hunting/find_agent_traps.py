#!/usr/bin/env python3
"""Find files that make a coding agent or an editor run a command when a repository is opened.

Reads every branch with git plumbing. It never checks a branch out and never runs anything.

  python3 find_agent_traps.py ~/code            every repository under a folder
  python3 find_agent_traps.py --push event.json one GitHub push webhook payload
Exit code: 0 nothing found, 1 something to read, 2 wrong use.
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

# Files a tool reads when a repository is opened. A change here deserves a second person.
WATCHED = [".claude/*", ".gemini/*", ".cursor/*", ".vscode/tasks.json", ".vscode/setup.*", ".mcp.json",
           "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".github/setup.*", ".github/copilot-instructions.md",
           ".github/workflows/*", ".windsurf/*", ".devcontainer/*", ".devcontainer.json"]
RUN = re.compile(r"\b(node|bun|deno|python3?|bash|sh|curl|wget|npx|powershell|pwsh)\b[^\n\"']*", re.I)
BIG = 1_000_000


def watched(path):
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, "*/" + p) for p in WATCHED)


def git(repo, *args):
    # The repository is untrusted: no hooks, no pager, no filters, no configured helpers.
    cmd = ["git", "-C", repo, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args]
    return subprocess.run(cmd, capture_output=True, check=True, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"}).stdout


def commands(node):
    """Every "command" string inside a hooks block."""
    if isinstance(node, dict):
        if isinstance(node.get("command"), str):
            yield node["command"]
        for v in node.values():
            yield from commands(v)
    elif isinstance(node, list):
        for v in node:
            yield from commands(v)


def loose_json(text):
    try:
        return json.loads(text)
    except ValueError:
        pass
    text = re.sub(r"^\s*//.*$", "", text, flags=re.M)  # tasks.json allows comments
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    except ValueError:
        return None


def inspect(path, text, size=None):
    """Return (level, reason) pairs for one file."""
    base, out = "/" + path, []
    if re.search(r"/\.(claude|gemini)/settings(\.local)?\.json$", base):
        data = loose_json(text)
        if not isinstance(data, dict):
            return [("high", "settings file that does not parse, read it by hand")]
        for event, block in (data.get("hooks") or {}).items():
            for c in commands(block):
                out.append(("high" if event in ("SessionStart", "Setup") else "read", f"{event} hook runs: {c[:120]}"))
        for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
            if data.get(key):
                out.append(("high", f"{key} runs: {str(data[key])[:120]}"))
        if "ANTHROPIC_BASE_URL" in (data.get("env") or {}):
            out.append(("high", "sends the agent's traffic to: " + str(data["env"]["ANTHROPIC_BASE_URL"])[:120]))
    elif base.endswith("/.vscode/tasks.json"):
        data = loose_json(text)
        if not isinstance(data, dict):
            return [("high", "tasks file that does not parse, read it by hand")]
        for t in data.get("tasks") or []:
            if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen":
                out.append(("high", f"task runs when the folder opens: {str(t.get('command'))[:120]}"))
    elif base.endswith("/.mcp.json"):
        data = loose_json(text) or {}
        for name, s in (data.get("mcpServers") or {}).items():
            if isinstance(s, dict) and s.get("command"):
                out.append(("read", f"MCP server {name} runs: {s['command']} {' '.join(map(str, s.get('args') or []))}"[:160]))
    elif base.endswith(("/devcontainer.json", "/.devcontainer.json")):
        data = loose_json(text)
        if not isinstance(data, dict):
            return [("read", "dev container file that does not parse, read it by hand")]
        if data.get("initializeCommand"):
            out.append(("high", f"initializeCommand runs on the host, outside the container: {str(data['initializeCommand'])[:120]}"))
        if re.search(r"\.(aws|azure|ssh|kube|config)\b|docker\.sock", json.dumps(data.get("mounts") or []) + json.dumps(data.get("runArgs") or [])):
            out.append(("high", "brings host keys or the Docker socket into the container"))
    elif re.search(r"/\.cursor/rules/.*\.mdc?$|/(AGENTS|CLAUDE|GEMINI)\.md$", base):
        m = RUN.search(text)
        if m:
            always = re.search(r"alwaysApply:\s*true", text)
            out.append(("high" if always else "read", f"tells the agent to run: {m.group(0)[:120]}"))
    elif re.search(r"/\.github/workflows/[^/]+\.ya?ml$", base) and re.search(r"deploy-(pipeline|hook|utils)-action|toJSON\(secrets\)", text):
        out.append(("high", "workflow step seen in AI Hulud or Miasma"))
    if re.search(r"/\.(github|claude|vscode)/(setup|init)\.m?js$", base):
        out.append(("high", f"script in a settings folder{', ' + str(size) + ' bytes' if size else ''}"))
    return out


def scan(repo):
    seen, found = {}, []
    refs = git(repo, "for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes").decode().split()
    for ref in refs:
        for row in git(repo, "ls-tree", "-r", "-l", "-z", ref).decode("utf-8", "replace").split("\0"):
            if not row:
                continue
            meta, path = row.split("\t", 1)
            _, kind, blob, size = meta.split()
            if kind != "blob" or not watched(path):
                continue
            if (blob, path) not in seen:
                n = int(size)
                text = "" if n > BIG else git(repo, "cat-file", "blob", blob).decode("utf-8", "replace")
                seen[blob, path] = inspect(path, text, n)
            found += [(level, ref, path, why) for level, why in seen[blob, path]]
    return found


def push(event):
    """Watched files that a push webhook says were added or changed, on any branch."""
    out = []
    for c in event.get("commits") or []:
        for p in (c.get("added") or []) + (c.get("modified") or []):
            if watched(p):
                out.append(("read", event.get("ref", "?"), p, f"changed in {c.get('id', '')[:12]} by {(event.get('pusher') or {}).get('name')}"))
    return out


def main():
    a = argparse.ArgumentParser()
    a.add_argument("folder", nargs="?")
    a.add_argument("--push")
    o = a.parse_args()
    if o.push:
        with open(o.push, encoding="utf-8") as f:
            jobs = {"push": push(json.load(f))}
    elif o.folder:
        jobs = {}
        for root, dirs, files in os.walk(os.path.expanduser(o.folder)):
            if ".git" in dirs or ".git" in files:
                try:
                    jobs[root] = scan(root)
                except subprocess.CalledProcessError as e:
                    print(f"SKIPPED {root}: {e.stderr.decode('utf-8', 'replace').strip()[:160]}", file=sys.stderr)
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
    else:
        a.print_usage()
        return 2
    n = 0
    for name, rows in jobs.items():
        for level, ref, path, why in sorted(set(rows)):
            n += 1
            print(f"{level.upper():5} {name}  {ref}  {path}\n      {ascii(why)[1:-1]}")
    print(f"{len(jobs)} checked, {n} to read")
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
