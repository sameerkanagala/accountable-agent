"""What is running: hashes of the code, the policies and every component. Used by the agent and the key service."""
import json
import os
import re
from pathlib import Path

from . import __version__, brains, fares_server, redact
from .crypto import canon, sha256

ROOT = Path(__file__).resolve().parent.parent
KEY_SERVICE_VERSION = "1.0.0"


def key_service_identity() -> dict:
    return {"name": "key-service", "version": KEY_SERVICE_VERSION,
            "sha256": sha256((Path(__file__).parent / "keeper.py").read_bytes())}


def load_lock() -> dict | None:
    path = ROOT / "corpus.lock.json"
    return json.loads(path.read_text()) if path.exists() else None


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
            "key_service": pick(key_service_identity()),
            "live_data_server": {"version": fares_server.VERSION, "sha256": sha256(Path(fares_server.__file__).read_bytes())},
        },
        "policies": {k: {"version": p["version"], "sha256": sha256(canon(p))} for k, p in policies.items()},
        "corpus_lock_sha256": sha256(canon(lock)),
    }
