"""The agent: redact, look up, propose, gate, sign."""
import json
import os
import re
import secrets
import sys
import time
import uuid
from contextlib import AsyncExitStack
from datetime import datetime
from pathlib import Path

from mcp import Client, StdioServerParameters

from . import __version__, brains, fares_server, redact
from .corpus import Corpus, Snapshot, Workspace, now_iso
from .crypto import Signer, canon, ensure_keys, open_unverified, sha256
from .embed import Embedder

ROOT = Path(__file__).resolve().parent.parent
TOOLS = {"get_fares": {"origin", "destination"}, "get_flight_status": {"flight"}}
_NUM = re.compile(r"\d+(?:\.\d+)?")


def numbers(text: str) -> set[str]:
    return set(_NUM.findall(re.sub(r"(?<=\d),(?=\d{3})", "", text)))


def source_commit() -> str | None:
    """The Git commit the host says it deployed. Railway sets the first name; set the second elsewhere."""
    commit = os.environ.get("RAILWAY_GIT_COMMIT_SHA") or os.environ.get("SOURCE_COMMIT") or ""
    return commit if re.fullmatch(r"[0-9a-f]{40}", commit) else None


def build_digest() -> dict:
    """Hash of the code that is actually running, plus the pinned dependency list."""
    pkg = Path(__file__).parent
    files = sorted([*pkg.glob("*.py"), *pkg.glob("*.json"), *pkg.glob("static/*.*")]) + [ROOT / "requirements.txt"]
    manifest = {str(p.relative_to(ROOT)): sha256(p.read_bytes()) for p in files}
    return {"name": "proof-agent", "version": __version__, "sha256": sha256(canon(manifest)), "commit": source_commit()}


def load_policies() -> dict[str, dict]:
    ps = [json.loads(p.read_text()) for p in sorted((ROOT / "policies").glob("*.json"))]
    return {p["id"]: p for p in ps}


def pick(identity: dict) -> dict:
    return {k: identity[k] for k in ("version", "sha256")}


def release_statement(policies: dict, embedder, lock: dict) -> dict:
    return {
        "schema": "proofagent.release/v2",
        "components": {
            "build": {**pick(build_digest()), "commit": source_commit()},
            "answerer": {"version": brains.VERSION, "sha256": brains.SOURCE_SHA256},
            "redactor": pick(redact.identity()),
            "embedder": {"version": embedder.version, "sha256": embedder.sha256},
            "live_data_server": {"version": fares_server.VERSION, "sha256": sha256(Path(fares_server.__file__).read_bytes())},
        },
        "policies": {k: {"version": p["version"], "sha256": sha256(canon(p))} for k, p in policies.items()},
        "corpus_lock_sha256": sha256(canon(lock)),
    }


def stale_docs(index: Snapshot, head: Snapshot) -> list[dict]:
    return [{"doc": k, "indexed": index.docs[k].version, "published": d.version}
            for k, d in sorted(head.docs.items()) if index.docs[k].sha256 != d.sha256]


class Toolbox:
    """Everything a brain can touch. Records each lookup so it ends up in the receipt."""

    def __init__(self, ws: Workspace, index: Snapshot, policy: dict, fares, receipt_id: str):
        self.ws, self.index, self.policy, self.fares, self.receipt_id = ws, index, policy, fares, receipt_id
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
        reply = await self.fares.call_tool(tool, {**args, "request_id": self.receipt_id}, read_timeout_seconds=10)
        if reply.is_error:
            raise ValueError("The live data service returned an error.")
        envelope = json.loads(reply.content[0].text)
        ref = f"T{len(self.tools) + 1}"
        self.tools[ref] = envelope
        return {"ref": ref, "result": open_unverified(envelope)["result"]}

    def section_evidence(self, ref: str) -> dict:
        e = self.sections[ref]
        d, s = self.index.sections[e["i"]]
        return {"ref": ref, "leaf": self.index.leaves[e["i"]], "document": d.title, "text": s.text,
                "score": e["score"], "query": e["query"], "proof": self.index.proofs[e["i"]]}


class Agent:
    def __init__(self, keys_dir: Path, brain=None, embedder=None):
        self.keys_dir = Path(keys_dir)
        self.trust = ensure_keys(self.keys_dir)
        self.signer = Signer.load("agent", self.keys_dir)
        self.sandbox_signer = Signer.load("sandbox", self.keys_dir)
        self.embedder = embedder or Embedder()
        lock_file = ROOT / "corpus.lock.json"
        lock = json.loads(lock_file.read_text()) if lock_file.exists() else None
        self.corpus = Corpus(ROOT / "corpus", Signer.load("corpus", self.keys_dir), self.embedder, lock)
        self.policies = load_policies()
        self.build, self.redactor = build_digest(), redact.identity()
        rel = self.keys_dir / "release.json"
        self.release = json.loads(rel.read_text()) if rel.exists() else None
        if brain is None:
            brain = brains.ClaudeBrain() if os.environ.get("ANTHROPIC_API_KEY") else brains.RulesBrain(self.embedder)
        self.brain, self.fares = brain, None

    def sign_release(self):
        """In production this runs in CI with a key the agent process never sees."""
        lock = self.corpus.lock()
        (ROOT / "corpus.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
        self.release = Signer.load("release", self.keys_dir).sign(
            "release", release_statement(self.policies, self.embedder, lock))
        (self.keys_dir / "release.json").write_text(json.dumps(self.release, indent=2))

    async def __aenter__(self):
        self._stack = AsyncExitStack()
        env = {**os.environ, "PROOFAGENT_KEYS": str(self.keys_dir.resolve())}
        env.pop("ANTHROPIC_API_KEY", None)
        self.fares = await self._stack.enter_async_context(Client(StdioServerParameters(
            command=sys.executable, args=["-m", "proofagent.fares_server"], env=env, cwd=str(ROOT))))
        return self

    async def __aexit__(self, *exc):
        await self._stack.aclose()

    def workspace(self, **kw) -> Workspace:
        return Workspace(self.corpus, self.sandbox_signer, **kw)

    # -- the main path ----------------------------------------------------------
    async def ask(self, question: str, ws: Workspace, policy_id: str = "hold",
                  seq: int = 1, prev: str | None = None) -> dict:
        policy = self.policies[policy_id]
        receipt_id, salt = str(uuid.uuid4()), secrets.token_hex(16)
        clean, redacted = redact.redact(question)

        caught_up = False
        if policy["freshness"]["on_stale_index"] == "reread" and ws.behind():
            ws.index_now()
            caught_up = True

        index = ws.index  # pinned: every lookup in this answer uses the same snapshot
        box = Toolbox(ws, index, policy, self.fares, receipt_id)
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
        }
        envelope = self.signer.sign("receipt", receipt)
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
