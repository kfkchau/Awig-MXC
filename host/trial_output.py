"""Exclusive JSON records for the fixed local trial."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def save_report(name, report):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}",name):
        raise ValueError("a report name must be a simple lowercase label")
    folder = ROOT/"evidence/lite"
    if folder.resolve() != folder:
        raise ValueError("redirected report directory")
    folder.mkdir(exist_ok=True)
    path = folder/(name+".json")
    with path.open("x",encoding="utf-8",newline="\n") as file:
        json.dump(report,file,indent=2,sort_keys=True)
        file.write("\n")
    return path
