"""MCP server for live fares and flight status, backed by SQLite.

It signs every result with its own key. The agent passes that attestation through
untouched, so it cannot invent a price or alter one without breaking the signature.
Run on its own:  python -m proofagent.fares_server
"""
import json
import os
import random
import sqlite3
import time
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from . import __version__
from .corpus import now_iso
from .crypto import Signer, sha256

TICK_S = 15  # prices move every 15 seconds
AIRPORTS = {"BOS": "Boston", "JFK": "New York", "ORD": "Chicago", "SFO": "San Francisco",
            "LIS": "Lisbon", "DUB": "Dublin", "KEF": "Reykjavik"}
ROUTES = [("SK101", "BOS", "LIS", 412), ("SK118", "JFK", "DUB", 365), ("SK204", "ORD", "KEF", 338),
          ("SK231", "SFO", "JFK", 189), ("SK305", "BOS", "SFO", 214), ("SK342", "JFK", "LIS", 439)]
BRANDS = {"Saver": 1.0, "Classic": 1.28, "Flex": 1.71}
STATUSES = [("On time", 0), ("On time", 0), ("On time", 0), ("Delayed", 35), ("Delayed", 190), ("Cancelled", 0)]


def open_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE routes(flight TEXT PRIMARY KEY, origin TEXT, destination TEXT, base INTEGER);
        CREATE TABLE fares(flight TEXT, fare_type TEXT, usd INTEGER, row_version INTEGER,
                           PRIMARY KEY(flight, fare_type));
        CREATE TABLE status(flight TEXT PRIMARY KEY, state TEXT, delay_minutes INTEGER, gate TEXT,
                            row_version INTEGER);
    """)
    db.executemany("INSERT INTO routes VALUES (?,?,?,?)", ROUTES)
    return db


def refresh(db: sqlite3.Connection, tick: int):
    """Stand-in for a revenue-management feed. Updates rows in place, so the database never grows."""
    for flight, _, _, base in ROUTES:
        rng = random.Random(f"{flight}:{tick}")
        drift = 1 + rng.uniform(-0.12, 0.12)
        db.executemany("INSERT OR REPLACE INTO fares VALUES (?,?,?,?)",
                       [(flight, b, round(base * m * drift), tick) for b, m in BRANDS.items()])
        slow = random.Random(f"{flight}:{tick // 40}")
        state, delay = slow.choice(STATUSES)
        db.execute("INSERT OR REPLACE INTO status VALUES (?,?,?,?,?)",
                   (flight, state, delay, f"{slow.choice('ABC')}{slow.randint(1, 28)}", tick))
    db.commit()


def build_server(signer: Signer) -> MCPServer:
    db, state = open_db(), {"tick": None}
    source = sha256(Path(__file__).read_bytes())
    server = MCPServer("skylark-fares", version=__version__,
                       instructions="Live Skylark Air fares and flight status. Results are signed.")

    def current() -> sqlite3.Connection:
        tick = int(time.time() // TICK_S)
        if tick != state["tick"]:
            refresh(db, tick)
            state["tick"] = tick
        return db

    def attest(tool: str, args: dict, request_id: str, result: dict) -> str:
        # request_id is the receipt id, so an old result cannot be replayed into a new answer.
        return json.dumps(signer.sign("tool-result", {
            "schema": "proofagent.tool-result/v1",
            "server": {"name": "skylark-fares", "version": __version__, "source_sha256": source},
            "tool": tool, "args": args, "request_id": request_id,
            "observed_at": now_iso(), "result": result,
        }))

    @server.tool(structured_output=False)
    def get_fares(origin: str, destination: str, request_id: str) -> str:
        """Current one-way fares per passenger in USD between two airports, by three-letter code."""
        o, d = origin.upper()[:3], destination.upper()[:3]
        rows = current().execute(
            "SELECT r.flight, f.fare_type, f.usd, f.row_version FROM routes r JOIN fares f USING(flight) "
            "WHERE r.origin=? AND r.destination=? ORDER BY f.usd", (o, d)).fetchall()
        return attest("get_fares", {"origin": o, "destination": d}, request_id, {
            "found": bool(rows), "origin": AIRPORTS.get(o, o), "destination": AIRPORTS.get(d, d),
            "currency": "USD", "fares": [dict(r) for r in rows]})

    @server.tool(structured_output=False)
    def get_flight_status(flight: str, request_id: str) -> str:
        """Current status, delay in minutes and gate for a Skylark flight number such as SK101."""
        f = flight.upper().replace(" ", "")[:8]
        row = current().execute(
            "SELECT r.flight, r.origin, r.destination, s.state, s.delay_minutes, s.gate, s.row_version "
            "FROM routes r JOIN status s USING(flight) WHERE r.flight=?", (f,)).fetchone()
        result = {"found": bool(row), "flight": f}
        if row:
            result |= dict(row) | {"origin": AIRPORTS[row["origin"]], "destination": AIRPORTS[row["destination"]]}
        return attest("get_flight_status", {"flight": f}, request_id, result)

    return server


if __name__ == "__main__":
    build_server(Signer.load("fares", Path(os.environ["PROOFAGENT_KEYS"]))).run("stdio")
