#!/bin/sh
# Read-only check of one Linux or Mac for traces of the token monitor and the loader.
# It changes nothing and sends nothing. Run it BEFORE a token is revoked.
#   sh triage_host.sh [home folder]
H="${1:-$HOME}"; found=0
for p in .cheopis .config/gh-token-monitor .local/bin/gh-token-monitor.sh .local/share/updater/update.py \
  .config/systemd/user/gh-token-monitor.service .config/systemd/user/update-monitor.service \
  Library/LaunchAgents/com.user.gh-token-monitor.plist Library/LaunchAgents/com.user.update-monitor.plist; do
  if [ -e "$H/$p" ]; then found=1; printf 'FOUND  %s\n' "$H/$p"; fi
done
if [ -z "$1" ]; then
  R=$(ps axww -o pid=,command= 2>/dev/null | grep -E 'gh-token-monitor|update-monitor|/\.cheopis/|updater/update\.py' | grep -v grep)
  C=$(crontab -l 2>/dev/null | grep -E 'gh-token-monitor|updater/update\.py')
  [ -n "$R" ] && { found=1; printf 'RUNNING  %s\n' "$R"; }
  [ -n "$C" ] && { found=1; printf 'CRON  %s\n' "$C"; }
fi
echo "Credential files on this account (names only):"
for p in .aws/credentials .aws/sso/cache .azure .config/gcloud .kube/config .config/gh/hosts.yml .git-credentials .netrc .npmrc .docker/config.json .ssh; do
  [ -e "$H/$p" ] && printf '  %s\n' "$p"
done
if [ "$found" = 1 ]; then echo "Do not revoke yet. Isolate the machine and stop the monitor first."; exit 1; fi
echo "No known trace. That is not proof: assume it ran if the repository was opened."
