#!/usr/bin/env python3
"""Makes siem/*.txt in each pack from rule.yml. Needs: pip install pysigma pysigma-backend-splunk pysigma-backend-elasticsearch pysigma-backend-kusto

  python3 catch/convert.py          writes the files        --check   fails when a file is old

The output is converted and was not run in a SIEM. Field names are the names of the log. Your parser may use others.
Two mistakes of the converters made us write four files by hand: it reads a field with dots as a text, and it drops events where one of two compared fields is missing."""
import json, pathlib, re, sys
from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.kusto import KustoBackend
HERE = pathlib.Path(__file__).resolve().parent; old = []
for rule in sorted(HERE.glob("[01]*/rule.yml")):
    for name, make in (("splunk", SplunkBackend), ("elastic", LuceneBackend), ("sentinel", KustoBackend)):
        out = rule.parent / f"siem/{name}.txt"
        if name in json.loads((rule.parent / "pack.json").read_text())["hand"]: continue  # the converter is wrong here, see the first line of the file
        try: text = make().convert(SigmaCollection.from_yaml(rule.read_text()))[0]
        except Exception as x: text = f"Not converted: {type(x).__name__}: {x}"
        if name == "sentinel" and re.search(r"'[\w.]+\.[\w./-]+'", str(text)): sys.exit(f"{rule}: the converter wrote a field name as a text. The check would always be true. Write this query by hand.")
        text = str(text).strip() + "\n"
        if "--check" in sys.argv: old += [str(out)] if not out.exists() or out.read_text() != text else []
        else: out.parent.mkdir(exist_ok=True); out.write_text(text); print(f"== {out.relative_to(HERE)}\n{text}")
if old: sys.exit("Old: " + ", ".join(old))
