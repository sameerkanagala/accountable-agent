"""How the agent talks to the key service, and how it starts a private one for local use."""
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent


class KeeperUnavailable(Exception):
    """The key service can't be reached or isn't ready, so nothing can be signed."""


class KeeperRefused(Exception):
    """The key service looked at a receipt and would not sign it."""


class KeeperClient:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self._headers = {"authorization": f"Bearer {token}"}
        self._http = httpx2.AsyncClient(base_url=self.url, headers=self._headers, timeout=20, trust_env=False)

    async def close(self):
        await self._http.aclose()

    async def _call(self, method: str, path: str, body=None) -> dict:
        try:
            res = await self._http.request(method, path, json=body)
        except httpx2.HTTPError as e:
            raise KeeperUnavailable(f"The key service can't be reached ({type(e).__name__}).") from None
        if res.status_code == 422:
            raise KeeperRefused(res.json().get("detail", "Not signed."))
        if res.status_code != 200:
            raise KeeperUnavailable(f"The key service answered {res.status_code}.")
        return res.json()

    async def identity(self) -> dict:
        return await self._call("GET", "/identity")

    async def rulebook(self, applied: list[str]) -> dict:
        return await self._call("POST", "/rulebook", {"applied": applied})

    async def receipt(self, receipt: dict) -> dict:
        return await self._call("POST", "/receipt", receipt)

    async def live(self, tool: str, args: dict) -> dict:
        """One MCP call. A fresh connection each time, so a restarted key service is no problem."""
        try:
            async with httpx2.AsyncClient(headers=self._headers, timeout=20, trust_env=False) as http:
                async with Client(streamable_http_client(f"{self.url}/mcp", http_client=http)) as mcp:
                    reply = await mcp.call_tool(tool, args, read_timeout_seconds=10)
        except Exception as e:
            raise KeeperUnavailable(f"The live data service can't be reached ({type(e).__name__}).") from None
        if reply.is_error:
            raise ValueError("The live data service returned an error.")
        return json.loads(reply.content[0].text)


@asynccontextmanager
async def connect(keys_dir: Path | None = None, wait_s: float = 90):
    """Use the service at KEEPER_URL, or start one beside us when it isn't set."""
    url, token, child = os.environ.get("KEEPER_URL"), os.environ.get("KEEPER_TOKEN", ""), None
    if not url:
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        url, token = f"http://127.0.0.1:{port}", secrets.token_urlsafe(32)
        env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
        env |= {"KEEPER_TOKEN": token, "PROOFAGENT_KEYS": str(Path(keys_dir or "keys").resolve())}
        child = subprocess.Popen([sys.executable, "-m", "proofagent.cli", "keeper", "--loopback", "--port", str(port)],
                                 env=env, cwd=ROOT)
    client = KeeperClient(url, token)
    try:
        deadline = time.time() + wait_s
        while True:
            try:
                await client.identity()
                break
            except KeeperUnavailable as e:
                if child and child.poll() is not None:
                    raise RuntimeError("The key service stopped while starting. Its message is above.") from None
                if time.time() > deadline:
                    raise RuntimeError(f"No key service at {url}. {e}") from None
                await asyncio.sleep(0.25)
        yield client
    finally:
        await client.close()
        if child:
            child.terminate()
            await asyncio.to_thread(child.wait)
