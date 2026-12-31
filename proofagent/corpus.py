"""Versioned corpus, snapshots, and a private ephemeral workspace per visitor.

Two pointers matter:
  head   what is published right now
  index  what retrieval can actually see
Publishing moves `head` at once. `index` follows after a delay, like a real embedding job.
Both are manifests signed by the key service, so a receipt can prove whether the index was behind.
"""
import copy
import re
import time
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path

import numpy as np

from .crypto import canon, merkle, sha256

_SECTION = re.compile(r"^## (?P<title>.+?) \{#(?P<id>[a-z0-9-]+)\}\n(?P<text>.*?)(?=^## |\Z)", re.M | re.S)


def now_iso(t: float | None = None) -> str:
    return datetime.fromtimestamp(t or time.time(), timezone.utc).isoformat(timespec="milliseconds")


class CorpusError(Exception):
    """The request can't be applied; the message is safe to show to a visitor."""


@dataclass(frozen=True)
class Section:
    id: str
    title: str
    text: str

    @property
    def sha256(self) -> str:
        return sha256(self.text)

    @property
    def embed_text(self) -> str:
        return f"{self.title}. {self.text}"


@dataclass(frozen=True)
class DocVersion:
    doc: str
    title: str
    version: int
    effective_from: str
    sections: tuple[Section, ...]

    @property
    def sha256(self) -> str:
        return sha256(canon([self.doc, self.title, self.version, self.effective_from,
                             [[s.id, s.title, s.sha256] for s in self.sections]]))


def parse(path: Path) -> DocVersion:
    _, front, body = path.read_text(encoding="utf-8").split("---\n", 2)
    meta = dict(line.split(": ", 1) for line in front.strip().splitlines())
    sections = tuple(Section(m["id"], m["title"].strip(), " ".join(m["text"].split())) for m in _SECTION.finditer(body))
    if not sections or len({s.id for s in sections}) != len(sections):
        raise ValueError(f"{path}: needs at least one section, and section ids must be unique")
    if path.stem != f"v{int(meta['version'])}":
        raise ValueError(f"{path}: file name and version do not match")
    date.fromisoformat(meta["effective_from"])
    return DocVersion(path.parent.name, meta["title"], int(meta["version"]), meta["effective_from"], sections)


class Snapshot:
    """A set of document versions with a Merkle root over every section.

    It holds no key. `envelope` is filled in once the key service has signed `statement()`.
    """

    def __init__(self, docs: dict[str, DocVersion], published_at: float,
                 version: int, edit: int = 0, based_on: str | None = None):
        self.version, self.edit = version, edit
        self.docs = docs
        self.sections = [(d, s) for _, d in sorted(docs.items()) for s in d.sections]
        self.leaves = [self.leaf(d, s) for d, s in self.sections]
        self.root, self.proofs = merkle([canon(x) for x in self.leaves])
        self.sandbox = edit > 0
        self.based_on, self.published_at = based_on, published_at
        self.envelope: dict | None = None

    def statement(self) -> dict:
        return {
            "schema": "proofagent.snapshot/v2",
            # Rulebook version: goes up by one with every document version that takes effect.
            # `edit` counts a visitor's private changes on top of it; `based_on` is the official root.
            "version": self.version, "edit": self.edit, "based_on": self.based_on,
            "scope": "sandbox" if self.sandbox else "corpus",
            "root": self.root,
            "leaf_count": len(self.leaves),
            "docs": {k: {"version": d.version, "sha256": d.sha256} for k, d in sorted(self.docs.items())},
            "published_at": now_iso(self.published_at),
        }

    @staticmethod
    def leaf(d: DocVersion, s: Section) -> dict:
        return {"doc": d.doc, "version": d.version, "effective_from": d.effective_from,
                "section": s.id, "title": s.title, "sha256": s.sha256}


class Corpus:
    """The official corpus on disk. Read-only at runtime and shared by every visitor."""

    def __init__(self, root: Path, embedder, lock: dict | None = None):
        self.versions: dict[str, list[DocVersion]] = {}
        for path in sorted(root.glob("*/v*.md")):
            v = parse(path)
            # A published version never changes. Fixing a typo means publishing a new version.
            locked = (lock or {}).get(f"{v.doc}@v{v.version}")
            if locked and locked != v.sha256:
                raise ValueError(f"{path} was edited after release. Add v{v.version + 1} instead.")
            self.versions.setdefault(v.doc, []).append(v)
        for vs in self.versions.values():
            vs.sort(key=lambda v: v.version)
        have = {f"{v.doc}@v{v.version}" for vs in self.versions.values() for v in vs}
        gone = [k for k in lock or {} if not k.startswith("rulebook@") and k not in have]
        if gone:
            raise ValueError(f"Released versions are missing from the corpus: {', '.join(gone)}")
        self.embedder = embedder
        self.vector = lru_cache(maxsize=4096)(lambda text: embedder.encode([text])[0])

        for e in self.editions():
            locked = (lock or {}).get(f"rulebook@v{e['version']}")
            if locked and locked != e["snapshot"].root:
                raise ValueError(f"Rulebook v{e['version']} was already released with different contents. "
                                 "Give the new document version a later effective_from date.")

    def lock(self) -> dict:
        """Hashes that may never change once released: each document version and each rulebook version."""
        docs = {f"{v.doc}@v{v.version}": v.sha256 for vs in self.versions.values() for v in vs}
        return docs | {f"rulebook@v{e['version']}": e["snapshot"].root for e in self.editions()}

    def _timeline(self) -> list[DocVersion]:
        return sorted((v for vs in self.versions.values() for v in vs), key=lambda v: (v.effective_from, v.doc, v.version))

    def editions(self) -> list[dict]:
        """Every rulebook version in effect so far, oldest first, with the change that created it."""
        return self._editions(datetime.now(timezone.utc).date().isoformat())

    @lru_cache(maxsize=2)
    def _editions(self, today: str) -> list[dict]:
        out, docs = [], {}
        for v in self._timeline():
            if v.effective_from > today:
                break
            if v.doc not in docs or v.version > docs[v.doc].version:
                docs = {**docs, v.doc: v}
            out.append({"version": len(out) + 1, "effective_from": v.effective_from, "change": v,
                        "snapshot": Snapshot(docs, time.time(), len(out) + 1)})
        return out

    def planned(self) -> list[DocVersion]:
        today = datetime.now(timezone.utc).date().isoformat()
        return [v for v in self._timeline() if v.effective_from > today]

    def active(self) -> Snapshot:
        """Latest version of each document whose effective date has arrived."""
        return self.editions()[-1]["snapshot"]


class Workspace:
    """One visitor's private view of the corpus. In memory only, and capped."""

    MAX_EDITS = 8
    MAX_TEXT = 700
    KEEP_VERSIONS = 5

    def __init__(self, corpus: Corpus, index_lag_s: float = 20.0):
        self.corpus, self.lag = corpus, index_lag_s
        self.reset()

    def reset(self):
        self.edits = 0
        self.applied: list[str] = []  # ids of the prepared changes, in order: all the key service is told
        self.history: dict[str, list[DocVersion]] = {}
        self._own: dict[str, DocVersion] = {}
        self._head = self._index = None
        self._index_due: float | None = None

    def clone(self) -> "Workspace":
        """A copy to try a change on. The original stays as it was if the key service won't sign it."""
        c = copy.copy(self)
        c.applied, c._own = list(self.applied), dict(self._own)
        c.history = {k: list(v) for k, v in self.history.items()}
        return c

    # -- pointers ---------------------------------------------------------------
    @property
    def head(self) -> Snapshot:
        return self._head or self.corpus.active()

    @property
    def index(self) -> Snapshot:
        if self._index_due is not None and time.time() >= self._index_due:
            self.index_now()
        return self._index or self.corpus.active()

    def behind(self) -> list[dict]:
        """Documents whose published version is newer than the one retrieval can see."""
        index, head = self.index.docs, self.head.docs
        return [{"doc": k, "indexed": index[k].version, "published": d.version}
                for k, d in sorted(head.items()) if index[k].sha256 != d.sha256]

    def document(self, doc: str, version: int) -> tuple[DocVersion, bool] | None:
        """Any official version, or one of this visitor's own. Returns (document, is_official)."""
        for versions, official in ((self.corpus.versions.get(doc, []), True), (self.history.get(doc, []), False)):
            for v in versions:
                if v.version == version:
                    return v, official
        return None

    def index_eta(self) -> float:
        return max(0.0, self._index_due - time.time()) if self.behind() and self._index_due else 0.0

    # -- changes ----------------------------------------------------------------
    def publish(self, doc: str, section: str, text: str) -> DocVersion:
        text = " ".join(text.split())
        current = self.head.docs.get(doc)
        if current is None or section not in {s.id for s in current.sections}:
            raise CorpusError("That section does not exist.")
        if not 20 <= len(text) <= self.MAX_TEXT:
            raise CorpusError(f"Section text must be 20 to {self.MAX_TEXT} characters.")
        if text == next(s.text for s in current.sections if s.id == section):
            raise CorpusError("Nothing changed, so there is no new version to publish.")
        if self.edits >= self.MAX_EDITS:
            raise CorpusError(f"This demo allows {self.MAX_EDITS} changes per visit. Undo them to start again.")

        before = self.index  # pin what retrieval sees before the head moves
        # Number past every official version, including ones that are not in effect yet.
        top = max(current.version, self.corpus.versions[doc][-1].version)
        new = replace(current, version=top + 1, effective_from=datetime.now(timezone.utc).date().isoformat(),
                      sections=tuple(replace(s, text=text) if s.id == section else s for s in current.sections))
        self._own[doc] = new
        self.history[doc] = (self.history.get(doc, []) + [new])[-self.KEEP_VERSIONS:]
        self._index = before
        base = self.corpus.active()
        self._head = Snapshot({**base.docs, **self._own}, time.time(),
                              base.version, self.edits + 1, base.root)
        if self._index_due is None:
            self._index_due = time.time() + self.lag
        self.edits += 1
        return new

    def index_now(self):
        if self._head:
            self._index = self._head
        self._index_due = None

    # -- retrieval --------------------------------------------------------------
    def search(self, query: str, top_k: int, snap: Snapshot) -> list[tuple[float, int]]:
        """Cosine similarity against one pinned snapshot. Returns (score, position)."""
        q = self.corpus.embedder.encode([query])[0]
        scores = np.stack([self.corpus.vector(s.embed_text) for _, s in snap.sections]) @ q
        order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))[:top_k]
        return [(round(float(scores[i]), 4), i) for i in order]
