"""Fail if a document version was added without locking it. `setup` writes the lock file."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
lock = json.loads((root / "corpus.lock.json").read_text())
missing = [f"{p.parent.name}@{p.stem}" for p in sorted((root / "corpus").glob("*/v*.md")) if f"{p.parent.name}@{p.stem}" not in lock]
if missing:
    sys.exit(f"Not locked: {', '.join(missing)}. Run `python -m proofagent.cli setup` and commit corpus.lock.json.")
print("Every document version is locked.")
