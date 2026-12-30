"""PII redaction. Runs before anything is embedded, sent to a model, logged or signed."""
import re
from pathlib import Path

from .crypto import sha256

NAME, VERSION = "regex-redactor", "1.1.0"


def _luhn(m: re.Match) -> bool:
    digits = [int(c) for c in m[0] if c.isdigit()][::-1]
    return 13 <= len(digits) <= 19 and sum(d if i % 2 == 0 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits)) % 10 == 0


# Order matters: the most specific patterns go first.
RULES = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
    ("CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), _luhn),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
    ("PHONE", re.compile(r"(?<![\w$])(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}\b"), None),
    ("BOOKING_REF", re.compile(r"(?i)(?<=\bbooking )(?:ref(?:erence)?\s*(?:is|:)?\s*)?(?=[A-Z0-9]*\d)[A-Z0-9]{6}\b"), None),
    ("PASSPORT", re.compile(r"(?i)(?<=\bpassport )(?:number\s*(?:is|:)?\s*)?[A-Z]{0,2}\d{6,9}\b"), None),
    ("NAME", re.compile(r"(?<=\b[Mm]y name is )[A-Z][\w'-]+(?: [A-Z][\w'-]+)?"), None),
]


def redact(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for label, pattern, accept in RULES:
        def swap(m, label=label, accept=accept):
            if accept and not accept(m):
                return m[0]
            counts[label] = counts.get(label, 0) + 1
            return f"[{label}]"
        text = pattern.sub(swap, text)
    return text, counts


def identity() -> dict:
    return {"name": NAME, "version": VERSION, "sha256": sha256(Path(__file__).read_bytes())}
