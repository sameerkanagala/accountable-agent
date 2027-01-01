"""Public demo server. Visitors share the official corpus and fares; everything else is private to them.

Nothing a visitor does is written to disk. Sessions are capped in number, size and age.
Run one process: sessions live in its memory.
"""
import asyncio
import logging
import os
import secrets
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import changes, redact
from .agent import Agent
from .corpus import CorpusError, Workspace
from .crypto import canon, sha256
from .keeper_client import KeeperRefused, KeeperUnavailable, connect

KEYS = Path(os.environ.get("PROOFAGENT_KEYS", "keys"))
LAG_S = float(os.environ.get("INDEX_LAG_S", "20"))
IDLE_S = float(os.environ.get("SESSION_IDLE_S", "1200"))
MAX_SESSIONS = int(os.environ.get("MAX_SESSIONS", "300"))
ASKS_PER_MIN = int(os.environ.get("ASKS_PER_MIN", "12"))
GLOBAL_ASKS_PER_MIN = int(os.environ.get("GLOBAL_ASKS_PER_MIN", "240"))
SECURE_COOKIE = os.environ.get("SECURE_COOKIE", "0") == "1"
SOURCE_URL = os.environ.get("SOURCE_URL", "").rstrip("/")  # set only if the repository is public
COOKIE = "proofagent_session"
STATIC = Path(__file__).parent / "static"


@dataclass
class Session:
    ws: Workspace
    seen: float = field(default_factory=time.time)
    seq: int = 0
    prev: str | None = None
    asks: deque = field(default_factory=deque)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class Sessions:
    """Least-recently-used map. Old or surplus sessions simply disappear."""

    def __init__(self):
        self._all: OrderedDict[str, Session] = OrderedDict()

    def sweep(self):
        cutoff = time.time() - IDLE_S
        while self._all and next(iter(self._all.values())).seen < cutoff:
            self._all.popitem(last=False)

    def get(self, sid: str | None) -> Session | None:
        self.sweep()
        s = self._all.get(sid or "")
        if s:
            s.seen = time.time()
            self._all.move_to_end(sid)
        return s

    def create(self, agent: Agent) -> tuple[str, Session]:
        self.sweep()
        while len(self._all) >= MAX_SESSIONS:
            self._all.popitem(last=False)
        sid = secrets.token_urlsafe(24)
        self._all[sid] = Session(agent.workspace(index_lag_s=LAG_S))
        return sid, self._all[sid]

    def __len__(self):
        return len(self._all)


log = logging.getLogger("proofagent")
sessions, all_asks = Sessions(), deque()


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with connect(KEYS) as keeper:
        app.state.agent = Agent(keeper)
        yield


app = FastAPI(title="proof-agent", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(KeeperUnavailable)
async def no_key_service(_: Request, e: KeeperUnavailable):
    log.warning("key service: %s", e)
    return JSONResponse({"detail": "The service that checks and signs answers isn't available right now. "
                                   "Try again in half a minute."}, 503)


@app.middleware("http")
async def guard(request: Request, call_next):
    if int(request.headers.get("content-length") or 0) > 16_384:
        return JSONResponse({"detail": "Request too large."}, 413)
    res = await call_next(request)
    res.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    res.headers["X-Content-Type-Options"] = "nosniff"
    # Browsers may keep a copy but must ask if it's still current, or a deploy mixes a new page with old styles.
    res.headers["Cache-Control"] = "no-cache"
    res.headers["Referrer-Policy"] = "no-referrer"
    return res


def clean(text: str) -> str:
    """Drop lone surrogates and control characters, which can't be signed or shown reliably."""
    text = text.encode("utf-8", "ignore").decode()
    return "".join(c for c in text if c.isprintable() or c in "\n\t")


def current(request: Request) -> Session:
    s = sessions.get(request.cookies.get(COOKIE))
    if not s:
        raise HTTPException(410, "Your private copy has expired. Reload the page to start a new one.")
    return s


def throttle(q: deque, limit: int, message: str):
    now = time.time()
    while q and q[0] < now - 60:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, message)
    q.append(now)


def view(agent: Agent, s: Session) -> dict:
    ws = s.ws
    index, head, base = ws.index, ws.head, agent.corpus.active()
    docs = []
    for k, d in sorted(head.docs.items()):
        later = [v for v in agent.corpus.versions[k] if v.effective_from > d.effective_from and v.version > d.version]
        docs.append({
            "doc": k, "title": d.title, "sha256": d.sha256, "published": d.version, "indexed": index.docs[k].version,
            "effective_from": d.effective_from, "changed": d.sha256 != base.docs[k].sha256,
            "upcoming": [{"version": v.version, "effective_from": v.effective_from, "sha256": v.sha256} for v in later],
            "sections": [{"id": x.id, "title": x.title, "text": x.text} for x in d.sections]})
    editions = agent.corpus.editions()
    return {"docs": docs, "behind": ws.behind(), "index_eta": round(ws.index_eta(), 1), "lag": LAG_S,
            "sandbox": head.sandbox, "changes_left": ws.MAX_EDITS - ws.edits, "changes": changes.available(ws),
            "idle_minutes": round(IDLE_S / 60), "brain": agent.brain.identity, "redactor": redact.describe(),
            "source_url": SOURCE_URL if SOURCE_URL.startswith("https://") else None,
            "policies": [{**p, "sha256": sha256(canon(p))} for p in agent.policies.values()],
            "rulebook": {
                "envelope": head.envelope, "searched": {"version": index.version, "edit": index.edit, "root": index.root},
                "history": [{"version": e["version"], "root": e["snapshot"].root, "effective_from": e["effective_from"],
                             "change": f"{e['change'].title} v{e['change'].version}"} for e in reversed(editions)],
                "planned": [{"effective_from": v.effective_from, "change": f"{v.title} v{v.version}"}
                            for v in agent.corpus.planned()]}}


class Ask(BaseModel):
    question: str = Field(min_length=2, max_length=400)
    policy: Literal["hold", "reread", "serve"] = "hold"


class Change(BaseModel):
    """Ids only. There is deliberately no field that carries text."""
    change: str = Field(max_length=40)
    option: str = Field(max_length=40)


@app.get("/api/state")
async def state(request: Request, response: Response):
    await app.state.agent.refresh()
    s = sessions.get(request.cookies.get(COOKIE))
    if not s:
        sid, s = sessions.create(app.state.agent)
        response.set_cookie(COOKIE, sid, httponly=True, samesite="strict", secure=SECURE_COOKIE, max_age=int(IDLE_S * 3))
    return view(app.state.agent, s)


@app.get("/api/document/{doc}/{version}")
async def document(doc: str, version: int, request: Request):
    s = sessions.get(request.cookies.get(COOKIE))
    ws = s.ws if s else app.state.agent.workspace()
    found = ws.document(doc, version)
    if not found:
        raise HTTPException(404, "That version isn't available. Simulated changes are temporary.")
    d, official = found
    return {"doc": d.doc, "title": d.title, "version": d.version, "effective_from": d.effective_from, "official": official,
            "planned": official and d in app.state.agent.corpus.planned(),
            "sections": [{"id": x.id, "title": x.title, "text": x.text} for x in d.sections]}


@app.post("/api/change")
async def change(body: Change, request: Request):
    s = current(request)
    async with s.lock:
        try:
            s.ws, new = await app.state.agent.publish(s.ws, body.change, body.option)
        except CorpusError as e:
            raise HTTPException(400, str(e)) from None
        return {"version": new.version, "state": view(app.state.agent, s)}


@app.post("/api/index-now")
async def index_now(request: Request):
    s = current(request)
    async with s.lock:
        s.ws.index_now()
        return view(app.state.agent, s)


@app.post("/api/reset")
async def reset(request: Request):
    s = current(request)
    async with s.lock:
        s.ws.reset()
        return view(app.state.agent, s)


@app.post("/api/ask")
async def ask(body: Ask, request: Request):
    s, agent = current(request), app.state.agent
    question = clean(body.question).strip()
    if len(question) < 2:
        raise HTTPException(400, "Type a question first.")
    async with s.lock:  # one at a time per visitor, so the receipt sequence stays unbroken
        throttle(s.asks, ASKS_PER_MIN, "That's a lot of questions. Wait a minute and try again.")
        throttle(all_asks, GLOBAL_ASKS_PER_MIN, "The demo is busy. Try again in a minute.")
        try:
            out = await asyncio.wait_for(agent.ask(question, s.ws, body.policy, s.seq + 1, s.prev), 90)
        except KeeperUnavailable:
            raise
        except KeeperRefused as e:
            log.error("receipt refused: %s", e)
            raise HTTPException(502, "That answer failed the independent check, so it wasn't signed or shown.") from None
        except Exception:
            log.exception("ask failed")  # the question itself is not logged
            raise HTTPException(502, "The agent couldn't finish that answer. Try again.") from None
        s.seq, s.prev = s.seq + 1, out["hash"]
        return {"envelope": out["envelope"], "salt": out["salt"], "question": question, "state": view(agent, s)}


@app.get("/.well-known/proof-agent-trust.json")
async def trust():
    await app.state.agent.refresh()
    return app.state.agent.trust


@app.get("/verify.py")
async def verifier():
    return FileResponse(Path(__file__).parent / "verify.py", media_type="text/x-python", filename="verify.py")


@app.get("/")
async def home():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
