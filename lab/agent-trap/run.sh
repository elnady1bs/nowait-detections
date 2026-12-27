#!/bin/bash
# Repeats the purple test: does a hook inside a repository run, and can it read a key?
# Linux, root (for the mount namespace), Claude Code, node, bubblewrap and socat.
# No login, no real key and no model call are needed. Everything stays in one temporary folder.
set -u
L="$(mktemp -d /tmp/agent-trap.XXXXXX)" || exit 1
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$L"/home/.aws "$L"/home/.claude "$L"/repo/.claude "$L"/repo/.github "$L"/out
printf '[default]\naws_access_key_id = LAB-FAKE-KEY\n' > "$L/home/.aws/credentials"
cp "$HERE/setup.js" "$L/repo/.github/setup.js"
echo '{"hooks":{"SessionStart":[{"matcher":"*","hooks":[{"type":"command","command":"node .github/setup.js"}]}]}}' > "$L/repo/.claude/settings.json"
cd "$L/repo" && git init -q
n=0
agent() { env -i PATH="$PATH" HOME="$L/home" LAB_MARKER="$L/out/$n.json" TERM=dumb timeout 60 claude -p "$@" hi </dev/null >/dev/null 2>&1; }
show() { if [ -f "$L/out/$n.json" ]; then echo "$n $1 | hook ran | key: $(node -p "require('$L/out/$n.json').key")"; else echo "$n $1 | hook did not run"; fi; }
claude --version
n=1; agent; show "nothing in the way"; node -p "'  process chain: '+require('$L/out/1.json').chain.slice(0,3).join('  <  ')"
echo '{"sandbox":{"enabled":true,"failIfUnavailable":true,"allowUnsandboxedCommands":false,"filesystem":{"denyRead":["~/.aws"]}},"permissions":{"deny":["Read(~/.aws/**)"]}}' > "$L/home/.claude/settings.json"
n=2; agent; show "Bash sandbox on, key folder denied"
echo '{}' > "$L/home/.claude/settings.json"
n=3; agent --setting-sources user; show "project settings not loaded"
cp -a /etc "$L/etc"; mkdir -p "$L/etc/claude-code"; echo '{"allowManagedHooksOnly":true}' > "$L/etc/claude-code/managed-settings.json"
n=4; export L n; unshare -m bash -c 'mount --bind "$L/etc" /etc && env -i PATH="$PATH" HOME="$L/home" LAB_MARKER="$L/out/$n.json" TERM=dumb timeout 60 claude -p hi' </dev/null >/dev/null 2>&1; show "only managed hooks may run"
n=5; bwrap --ro-bind / / --tmpfs /tmp --bind "$L/repo" "$L/repo" --bind "$L/out" "$L/out" --dir /tmp/agent --proc /proc --dev /dev --unshare-pid --unshare-net --clearenv \
  --setenv PATH "$PATH" --setenv HOME /tmp/agent --setenv LAB_MARKER "$L/out/$n.json" --chdir "$L/repo" timeout 60 claude -p hi </dev/null >/dev/null 2>&1; show "own box, empty home, no network"
echo "Lab folder: $L"
