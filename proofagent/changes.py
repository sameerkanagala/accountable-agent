"""Prepared rule changes a visitor can publish into their private copy of the rulebook.

Visitors choose from changes.json by id. No visitor-written text ever enters the corpus, so a
public demo can't be made to sign words its owner didn't write. Each change swaps one sentence.
"""
import json
from pathlib import Path

from .corpus import CorpusError, DocVersion, Workspace

CHANGES = json.loads((Path(__file__).parent / "changes.json").read_text(encoding="utf-8"))


def _section(docs: dict, change: dict) -> str:
    doc = docs.get(change["doc"])
    return next((s.text for s in doc.sections if s.id == change["section"]), "") if doc else ""


def _wordings(ws: Workspace, change: dict) -> tuple[dict, dict] | None:
    """(official wording, wording in the visitor's copy now), or None if the official rule has moved on."""
    base = _section(ws.corpus.active().docs, change)
    official = next((o for o in change["official"] if o["text"] in base), None)
    if not official:
        return None
    official = {"id": "official", **official}
    text = _section(ws.head.docs, change)
    now = next((o for o in [official, *change["options"]] if o["text"] in text), None)
    return (official, now) if now else None


def available(ws: Workspace) -> list[dict]:
    out = []
    for c in CHANGES:
        found = _wordings(ws, c)
        if found:
            official, now = found
            out.append({**{k: c[k] for k in ("id", "label", "doc", "section", "question")}, "now": now,
                        "options": [o for o in [official, *c["options"]] if o["id"] != now["id"]]})
    return out


def publish(ws: Workspace, change_id: str, option_id: str) -> tuple[DocVersion, dict]:
    change = next((c for c in available(ws) if c["id"] == change_id), None)
    option = next((o for o in change["options"] if o["id"] == option_id), None) if change else None
    if not option:
        raise CorpusError("That change isn't available. It may already be published.")
    text = _section(ws.head.docs, change).replace(change["now"]["text"], option["text"])
    new = ws.publish(change["doc"], change["section"], text)
    ws.applied.append(f"{change_id}/{option_id}")
    return new, change
