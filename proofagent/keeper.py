"""The key service. It holds every private key, and signs only what it built or checked itself.

    rulebook   built here from this service's own copy of the rules, given only change ids
    live data  looked up here, by the MCP server mounted at /mcp
    receipts   run through the independent verifier first, and refused if anything fails
    release    describes this service's own copy of the code

There is no "sign this" endpoint. An agent that has been broken into can ask for these four
things and nothing else.
"""
import hmac
import json
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field

from . import changes
from .corpus import Corpus, CorpusError, Workspace
from .crypto import Signer, ensure_keys, open_unverified
from .embed import Embedder
from .fares_server import build_server
from .release import ROOT, key_service_identity, load_lock, load_policies, release_statement
from .verify import FAIL, verify

MAX_BODY = 512_000
CLOCK_S = 30  # how far a receipt's time may be from this service's own clock


class Refused(Exception):
    """Not signed. The message says why."""


class Keeper:
    def __init__(self, keys_dir: Path):
        self.active = ensure_keys(keys_dir)
        self.trust = with_retired(self.active)
        self._sign = {role: Signer.load(role, keys_dir) for role in ("receipt", "corpus", "sandbox", "fares", "release")}
        self.embedder = Embedder()
        self.corpus = Corpus(ROOT / "corpus", self.embedder, load_lock())
        self.service = key_service_identity()
        self.release = self._sign["release"].sign(
            "release", release_statement(load_policies(), self.embedder, self.corpus.lock()))

    def fares_server(self):
        return build_server(self._sign["fares"])

    def rulebook(self, applied: list[str]) -> dict:
        """Rebuild the rulebook from our own files, replaying prepared changes by id."""
        ws = Workspace(self.corpus)
        for item in applied:
            change, _, option = item.partition("/")
            changes.publish(ws, change, option)
        return self._sign["sandbox" if ws.head.sandbox else "corpus"].sign("snapshot", ws.head.statement())

    def receipt(self, receipt: dict) -> dict:
        try:
            envelope = self._sign["receipt"].sign("receipt", receipt)  # stays here unless every check passes
            # Only current keys count, and similarity scores are recomputed with our own copy of the model.
            result = verify(envelope, self.active, embedder=self.embedder)
        except Exception as e:  # whatever was sent, the answer is no
            raise Refused(f"not a receipt: {type(e).__name__}") from None
        bad = next((c for c in result["checks"] if c["status"] == FAIL), None)
        if bad:
            raise Refused(f"{bad['label']}: {bad['detail']}")
        if receipt["schema"] != "proofagent.receipt/v2" or receipt.get("signer") != self.service:
            raise Refused("it doesn't name this key service")
        if abs(time.time() - _time(receipt["issued_at"])) > CLOCK_S:
            raise Refused("its time is not now")
        roots = self._current_roots()
        for which in ("index", "head"):
            st = open_unverified(receipt["corpus"][which])
            if (st["based_on"] if st["edit"] else st["root"]) not in roots:
                raise Refused("it uses an official rulebook that is no longer current")
        return envelope

    def _current_roots(self) -> set[str]:
        editions = self.corpus.editions()
        just_after_midnight = time.time() % 86400 < 120  # a question asked just before a rule took effect
        return {e["snapshot"].root for e in (editions[-2:] if just_after_midnight else editions[-1:])}


def _time(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()


def with_retired(active: dict) -> dict:
    """Add old public keys, so receipts signed before they were retired still verify."""
    path = ROOT / "retired-keys.json"
    retired = json.loads(path.read_text())["keys"] if path.exists() else {}
    return {**active, "keys": {**retired, **active["keys"]}}


class RulebookRequest(BaseModel):
    applied: list[str] = Field(max_length=Workspace.MAX_EDITS)


def build_app(keys_dir: Path, token: str) -> FastAPI:
    keeper = Keeper(keys_dir)
    # Host checks guard servers that browsers can reach. This one is private and needs the token.
    mcp_app = keeper.fares_server().streamable_http_app(
        stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))

    @asynccontextmanager
    async def lifespan(_):
        async with mcp_app.router.lifespan_context(mcp_app):
            yield

    app = FastAPI(title="key-service", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.url.path == "/health":
            return JSONResponse({"ok": True})
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given.encode(), f"Bearer {token}".encode()):
            return JSONResponse({"detail": "Not allowed."}, 401)
        length = request.headers.get("content-length", "0")
        if not re.fullmatch(r"\d{1,9}", length) or int(length) > MAX_BODY:
            return JSONResponse({"detail": "Request too large."}, 413)
        return await call_next(request)

    @app.get("/identity")
    async def identity():
        return {"trust": keeper.trust, "release": keeper.release, "service": keeper.service}

    @app.post("/rulebook")
    def rulebook(body: RulebookRequest):
        try:
            return keeper.rulebook(body.applied)
        except CorpusError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/receipt")
    def receipt(body: dict):
        try:
            return keeper.receipt(body)
        except Refused as e:
            raise HTTPException(422, f"Not signed. {e}") from None

    app.mount("/", mcp_app)
    return app


def run(keys_dir: Path, port: int, loopback: bool):
    """Serve on every address, IPv4 and IPv6, or on this machine only."""
    import socket
    import threading

    import uvicorn

    token = os.environ.get("KEEPER_TOKEN", "")
    if len(token) < 32:
        raise SystemExit("Set KEEPER_TOKEN to a random value of at least 32 characters, the same in both services.")
    if loopback:
        sock = socket.create_server(("127.0.0.1", port))
        parent = os.getppid()

        def follow():  # started by the agent for local use: stop when it does
            while os.getppid() == parent:
                time.sleep(1)
            os._exit(0)
        threading.Thread(target=follow, daemon=True).start()
    else:
        try:
            sock = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
        except (OSError, ValueError):
            sock = socket.create_server(("0.0.0.0", port))
    config = uvicorn.Config(build_app(keys_dir, token), log_level="warning" if loopback else "info")
    uvicorn.Server(config).run(sockets=[sock])
