"""PII redaction. Runs before anything is embedded, sent to a model, logged or signed.

This is a pattern matcher, not a classifier: it finds text with a recognisable shape.
CATCHES and MISSES below are shown to visitors, and the tests check that every example is true.
"""
import re
from pathlib import Path

from .crypto import sha256

NAME, VERSION = "regex-redactor", "1.2.0"


def _digits(low: int, high: int):
    return lambda s: low <= sum(c.isdigit() for c in s) <= high


def _card(s: str) -> bool:
    d = [int(c) for c in s if c.isdigit()][::-1]
    grouped = re.fullmatch(r"\d{4}([ -])\d{4}\1\d{4}\1\d{4}", s)  # card-shaped even if mistyped
    return bool(grouped) or (13 <= len(d) <= 19 and sum(
        n if i % 2 == 0 else sum(divmod(n * 2, 10)) for i, n in enumerate(d)) % 10 == 0)


_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
_DATE = rf"(?:\d{{1,4}}[/.-]\d{{1,2}}[/.-]\d{{1,4}}|\d{{1,2}} {_MONTH},? \d{{4}}|{_MONTH} \d{{1,2}},? \d{{4}})"
_STREET = r"(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Boulevard|Blvd|Court|Ct|Way|Place|Pl)"
_NOT_NAME = r"(?!(?:and|but|or|my|i|email|phone|call|can|not|on|in|at|the)\b)"

# (label, pattern, extra check). Only the group called "pii" is replaced. Most specific first.
RULES = [
    ("EMAIL", r"\b(?P<pii>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)\b", None),
    ("CARD", r"\b(?P<pii>\d(?:[ -]?\d){12,18})\b", _card),
    ("SSN", r"\b(?P<pii>\d{3}-\d{2}-\d{4})\b", None),
    ("DATE_OF_BIRTH", rf"(?i)\b(?:born(?: on)?|date of birth|birth ?date|birthday|dob)(?: is|:)? (?P<pii>{_DATE})\b", None),
    ("PASSPORT", r"(?i)\bpassport(?: (?:number|no\.?))?(?: is|:)? (?P<pii>[A-Z]{0,2}\d{6,9})\b", None),
    ("BOOKING_REF", r"(?i)\bbooking(?: (?:ref(?:erence)?|number|code))?(?: is|:)? (?P<pii>(?=[A-Z0-9]*\d)[A-Z0-9]{6})\b", None),
    ("PHONE", r"(?P<pii>\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5})\b", _digits(8, 15)),
    ("PHONE", r"(?<![\w$.])(?P<pii>(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4})\b", None),
    ("ADDRESS", rf"\b(?P<pii>\d{{1,5}} (?:[A-Z][\w']+ ){{1,3}}{_STREET})\b", None),
    ("NAME", rf"(?i:\bmy name is|\bmy name's) (?P<pii>{_NOT_NAME}[A-Za-z][\w'-]+(?: {_NOT_NAME}[A-Za-z][\w'-]+)?)", None),
    ("NAME", r"\b(?:I'm|I am|This is) (?P<pii>[A-Z][a-z'-]+ [A-Z][\w'-]+)\b", None),
]
_COMPILED = [(label, re.compile(p), check) for label, p, check in RULES]

# What visitors are told. Each example must be fully caught, or fully missed.
CATCHES = [
    ("Email address", "Write to ana@example.com"),
    ("Payment card number, even mistyped", "My card is 4242 4242 4242 4241"),
    ("US Social Security number", "SSN 123-45-6789"),
    ("Phone number, US or with a country code", "Call 6175550199 or +44 20 7946 0958"),
    ("Passport number, after the word passport", "My passport is X1234567"),
    ("Booking reference, after the word booking", "My booking reference is AB12CD"),
    ("Date of birth, when introduced as one", "I was born on 04/12/1988"),
    ("Street address, when capitalised", "I live at 12 Oak Street"),
    ("Name, when you introduce yourself", "My name is ana silva"),
]
MISSES = [
    ("A name mentioned any other way", "Priya Nair is travelling with me"),
    ("A place without a street number", "I live opposite Fenway Park"),
    ("An email written out in words", "Write to ana at example dot com"),
    ("A date with no hint that it's a birthday", "04/12/1988 is my big day"),
    ("Numbers from other countries' ID cards", "My ID card is 7845-1290-33"),
]


def redact(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for label, pattern, check in _COMPILED:
        def swap(m, label=label, check=check):
            if check and not check(m["pii"]):
                return m[0]
            counts[label] = counts.get(label, 0) + 1
            return m[0][:m.start("pii") - m.start()] + f"[{label}]" + m[0][m.end("pii") - m.start():]
        text = pattern.sub(swap, text)
    return text, counts


def identity() -> dict:
    return {"name": NAME, "version": VERSION, "sha256": sha256(Path(__file__).read_bytes())}


def describe() -> dict:
    """The published description of this version. Results come from running it, not from a list."""
    def run(rows):
        return [{"kind": kind, "example": ex, "result": redact(ex)[0]} for kind, ex in rows]
    return {**identity(), "catches": run(CATCHES), "misses": run(MISSES)}
