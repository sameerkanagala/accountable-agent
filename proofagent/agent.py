"""The agent: redact, look up, propose, gate, then ask the key service to check and sign."""
import os
import re
import secrets
import time
import uuid
from datetime import datetime

from . import brains, changes, redact
from .corpus import Corpus, DocVersion, Snapshot, Workspace, now_iso
from .crypto import canon, open_unverified, sha256
from .embed import Embedder
from .keeper_client import KeeperClient, KeeperRefused, KeeperUnavailable
from .release import ROOT, build_digest, load_lock, load_policies

TOOLS = {"get_fares": {"origin", "destination"}, "get_flight_status": {"flight"}}
_NUM = re.compile(r"\d+(?:\.\d+)?")


def numbers(text: str) -> set[str]:
    return set(_NUM.findall(re.sub(r"(?<=\d),(?=\d{3})", "", text)))


def stale_docs(index: Snapshot, head: Snapshot) -> list[dict]:
    return [{"doc": k, "indexed": index.docs[k].version, "published": d.version}
            for k, d in sorted(head.docs.items()) if index.docs[k].sha256 != d.sha256]


class Toolbox:
    """Everything a brain can touch. Records each lookup so it ends up in the receipt."""

    def __init__(self, ws: Workspace, index: Snapshot, policy: dict, keeper, receipt_id: str):
        self.ws, self.index, self.policy, self.keeper, self.receipt_id = ws, index, policy, keeper, receipt_id
        self.searches: list[dict] = []
        self.sections: dict[str, dict] = {}
        self.tools: dict[str, dict] = {}

    def search(self, query: str) -> list[dict]:
        """Sections at or above the policy's cosine limit. The rest are recorded but never shown."""
        rule, hits, seen = self.policy["retrieval"], [], []
        for score, i in self.ws.search(query, rule["top_k"], self.index):
            d, s = self.index.sections[i]
            seen.append({"doc": d.doc, "version": d.version, "section": s.id, "score": score})
            if score < rule["min_cosine"]:
                continue
            ref = next((r for r, e in self.sections.items() if e["i"] == i), None) or f"S{len(self.sections) + 1}"
            old = self.sections.get(ref)
            if old is None or score > old["score"]:
                self.sections[ref] = {"i": i, "score": score, "query": query}
            hits.append({"ref": ref, "document": d.title, "section": s.title, "text": s.text, "score": score})
        self.searches.append({"query": query, "results": seen})
        return hits

    async def call(self, tool: str, args: dict) -> dict:
        if tool not in TOOLS or set(args) != TOOLS[tool]:
            raise ValueError(f"Unknown tool or arguments: {tool}")
        envelope = await self.keeper.live(tool, {**args, "request_id": self.receipt_id})
        ref = f"T{len(self.tools) + 1}"
        self.tools[ref] = envelope
        return {"ref": ref, "result": open_unverified(envelope)["result"]}

    def section_evidence(self, ref: str) -> dict:
        e = self.sections[ref]
        d, s = self.index.sections[e["i"]]
        return {"ref": ref, "leaf": self.index.leaves[e["i"]], "document": d.title, "text": s.text,
                "score": e["score"], "query": e["query"], "proof": self.index.proofs[e["i"]]}


class Agent:
    """Holds no keys. Everything that needs a signature goes to the key service, which checks it first."""

    def __init__(self, keeper: KeeperClient, brain=None, embedder=None):
        self.keeper = keeper
        self.embedder = embedder or Embedder()
        self.corpus = Corpus(ROOT / "corpus", self.embedder, load_lock())
        self.policies = load_policies()
        self.build, self.redactor = build_digest(), redact.identity()
        if brain is None:
            brain = brains.ClaudeBrain() if os.environ.get("ANTHROPIC_API_KEY") else brains.RulesBrain(self.embedder)
        self.brain = brain
        self.trust = self.release = self.signer = None

    async def refresh(self):
        """Make sure we hold an approval for this build, and a signature for today's official rulebook."""
        if self.release is None or not self._approved():
            who = await self.keeper.identity()
            self.trust, self.release, self.signer = who["trust"], who["release"], who["service"]
            if not self._approved():
                raise KeeperUnavailable("The key service hasn't approved this version of the agent yet.")
        official = self.corpus.active()
        if official.envelope is None:
            official.envelope = await self._signed(official, [])

    def _approved(self) -> bool:
        want = open_unverified(self.release)["components"]["build"]
        return (want["sha256"], want.get("commit")) == (self.build["sha256"], self.build["commit"])

    async def _signed(self, snap: Snapshot, applied: list[str]) -> dict:
        envelope = await self.keeper.rulebook(applied)
        if open_unverified(envelope)["root"] != snap.root:
            raise KeeperUnavailable("The key service has a different rulebook. Undo your changes and try again.")
        return envelope

    def workspace(self, **kw) -> Workspace:
        return Workspace(self.corpus, **kw)

    async def publish(self, ws: Workspace, change: str, option: str) -> tuple[Workspace, DocVersion]:
        """Apply one prepared change. Returns a new workspace; the old one is untouched if signing fails."""
        await self.refresh()
        trial = ws.clone()
        new, _ = changes.publish(trial, change, option)
        trial.head.envelope = await self._signed(trial.head, trial.applied)
        return trial, new

    # -- the main path ----------------------------------------------------------
    async def ask(self, question: str, ws: Workspace, policy_id: str = "hold",
                  seq: int = 1, prev: str | None = None) -> dict:
        await self.refresh()
        policy = self.policies[policy_id]
        receipt_id, salt = str(uuid.uuid4()), secrets.token_hex(16)
        clean, redacted = redact.redact(question)

        caught_up = False
        if policy["freshness"]["on_stale_index"] == "reread" and ws.behind():
            ws.index_now()
            caught_up = True

        index = ws.index  # pinned: every lookup in this answer uses the same snapshot
        box = Toolbox(ws, index, policy, self.keeper, receipt_id)
        claims = await self.brain.run(clean, box)
        head = ws.head  # read last, so a change made while we were thinking still counts
        issued = time.time()

        decisions, cited_s, cited_t = self._gate(claims, box, index, head, policy, issued)
        blocked = [d for d in decisions if not d["pass"] and d["on_fail"] == "withhold"]
        stale = stale_docs(index, head)
        if blocked:
            text, claims = self._withheld(blocked[0]["rule"], stale, cited_s, box), []
        else:
            claims = [{"text": c["text"], "evidence": c["evidence"], **({"quote": c["quote"]} if c.get("quote") else {})}
                      for c in claims]
            text = " ".join(c["text"] for c in claims)

        receipt = {
            "schema": "proofagent.receipt/v2",
            "receipt_id": receipt_id, "seq": seq, "prev": prev, "issued_at": now_iso(issued),
            "scope": "sandbox" if index.sandbox or head.sandbox else "official",
            # The original wording is never stored: only a salted hash that the asker can open.
            "question": {"redacted": clean, "commitment": sha256(f"{salt}:{question}")},
            "outcome": "withheld" if blocked else "answered",
            "withheld_because": blocked[0]["rule"] if blocked else None,
            "answer": {"text": text, "sha256": sha256(text), "claims": claims},
            "evidence": {"sections": [box.section_evidence(r) for r in cited_s],
                         "tools": [{"ref": r, "attestation": box.tools[r]} for r in cited_t]},
            "searches": box.searches,
            "corpus": {"index": index.envelope, "head": head.envelope, "behind": stale, "reread": caught_up},
            "policy": {"id": policy["id"], "version": policy["version"], "sha256": sha256(canon(policy)), "body": policy, "decisions": decisions},
            "redactor": {**self.redactor, "redacted": redacted},
            "embedder": {"name": self.embedder.name, "version": self.embedder.version, "sha256": self.embedder.sha256},
            "agent": {"build": self.build, "brain": self.brain.identity},
            "release": self.release,
            "signer": self.signer,
        }
        # The key service runs the independent verifier on this and refuses to sign anything that fails.
        envelope = await self.keeper.receipt(receipt)
        if open_unverified(envelope) != receipt:
            raise KeeperRefused("The key service signed something other than this receipt.")
        return {"envelope": envelope, "receipt": receipt, "salt": salt,
                "hash": sha256(canon(receipt))}

    @staticmethod
    def _gate(claims, box, index, head, policy, issued):
        out = []

        def rule(name, ok, limit, observed, on_fail="withhold"):
            out.append({"rule": name, "pass": bool(ok), "limit": limit, "observed": observed, "on_fail": on_fail})

        refs = list(dict.fromkeys(c["evidence"] for c in claims))
        sections = [r for r in refs if r in box.sections]
        tools = [r for r in refs if r in box.tools]
        known = bool(claims) and len(sections) + len(tools) == len(refs)

        # Freshness comes first: if the index is behind, "no source" might just mean "not indexed yet".
        behind = {d["doc"] for d in stale_docs(index, head)}
        cited_docs = {index.sections[box.sections[r]["i"]][0].doc for r in sections}
        late = sorted(behind & cited_docs if refs else behind)
        serve = policy["freshness"]["on_stale_index"] == "serve"
        rule("index_current", not late, "published version", late or "current", "note" if serve else "withhold")
        rule("has_evidence", known, "every claim cited", f"{len(claims)} claims, {len(refs)} sources")

        if sections:
            low = min(box.sections[r]["score"] for r in sections)
            rule("min_cosine", low >= policy["retrieval"]["min_cosine"], policy["retrieval"]["min_cosine"], low)
        if tools:
            st = [open_unverified(box.tools[r]) for r in tools]
            age = max(issued - datetime.fromisoformat(s["observed_at"]).timestamp() for s in st)
            limit = policy["freshness"]["max_tool_age_s"]
            rule("tool_age", -5 <= age <= limit, limit, round(max(age, 0), 3))
            rule("tool_request_match", all(s["request_id"] == box.receipt_id for s in st), "this receipt", "matched"
                 if all(s["request_id"] == box.receipt_id for s in st) else "mismatch")
        if known:
            def source(ref):
                if ref in box.tools:
                    return canon(open_unverified(box.tools[ref])["result"]).decode()
                return index.sections[box.sections[ref]["i"]][1].text
            bad_q = [c for c in claims if c["evidence"] in box.sections
                     and not (c.get("quote") and c["quote"] in source(c["evidence"]))]
            bad_n = [c for c in claims if numbers(c["text"]) - numbers(source(c["evidence"]))]
            if policy["grounding"]["quotes_must_match"]:
                rule("quotes_match", not bad_q, "exact", f"{len(claims) - len(bad_q)} of {len(claims)}")
            if policy["grounding"]["numbers_must_match"]:
                rule("numbers_match", not bad_n, "in cited source", f"{len(claims) - len(bad_n)} of {len(claims)}")
        return out, sections, tools

    @staticmethod
    def _withheld(rule, stale, cited, box) -> str:
        if rule == "index_current":
            names = " and ".join(f"{box.index.docs[d['doc']].title} v{d['published']}" for d in stale)
            old = " and ".join(f"v{d['indexed']}" for d in stale)
            return (f"{names} has been published, but my search index still has {old}. "
                    "I'm holding this answer until the index catches up.")
        if rule == "has_evidence":
            return "I couldn't find anything in Skylark's published policies or live data that answers this, so I won't guess."
        if rule.startswith("tool_"):
            return "The live data I received was out of date or didn't match this request, so I'm not using it."
        return "I found something related, but couldn't back every statement with its source, so I'm holding the answer."
