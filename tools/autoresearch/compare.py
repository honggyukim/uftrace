#!/usr/bin/env python3
"""Regression-free pilot acceptance. Exit 0 only on strict improvement."""
import json, sys
from pathlib import Path
a,b=[json.loads(Path(x).read_text()) for x in sys.argv[1:]]
for key in ("evaluator_sha256","python","repeat","timeout"):
    if a[key]!=b[key]:
        raise SystemExit(f"Incomparable results: {key}")
if a["checks"].keys()!=b["checks"].keys():
    raise SystemExit("Incomparable checks")
lost=[k for k,v in a["checks"].items() if v and not b["checks"][k]]
won=[k for k,v in b["checks"].items() if v and not a["checks"][k]]
decision="KEEP" if won and not lost else "DISCARD"
print(json.dumps({"decision":decision,"gained":won,"lost":lost},indent=2))
sys.exit(0 if decision=="KEEP" else 1)
