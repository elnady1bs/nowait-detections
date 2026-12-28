#!/usr/bin/env python3
"""Asks a real PowerShell which spellings of the flag it accepts. The coded command only prints a word.

  python3 catch/093-encoded-powershell/spellings.py --pwsh PATH-TO-PWSH      writes events/own-spellings.jsonl

The lines have the shape of a process event, and we wrote them. What is recorded is the answer of PowerShell: did the command run?"""
import argparse, base64, json, os, pathlib, subprocess
HERE = pathlib.Path(__file__).resolve().parent
CODE = base64.b64encode("Write-Output SEEN-93".encode("utf-16le")).decode()
TRY = [("two dashes", "--enc"), ("a long dash", "\u2014enc"), ("a middle dash", "\u2013e"), ("a slash", "/ec"), ("one letter", "-e"), ("mixed case", "-eNCoDEd"), ("a wrong word", "-encodedcommandx"), ("a different flag, EncodedArguments", "-ea")]
a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--pwsh", required=True); a = a.parse_args()
env = {**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "NO_COLOR": "1"}; run = lambda *x: subprocess.run([a.pwsh, *x], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env).stdout
v = run("--version").strip(); rows = []
for what, flag in TRY:
    ran = "SEEN-93" in run("-NoProfile", flag, CODE)
    rows.append({"id": flag, "what": what, "ran": ran, "by": v + " on Linux", "event": {"EventID": 1, "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe", "OriginalFileName": "pwsh.dll", "CommandLine": f"pwsh.exe -NoProfile {flag} {CODE}"}}); print(f"{flag:<20}{'ran' if ran else 'refused'}")
(HERE / "events/own-spellings.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows))
