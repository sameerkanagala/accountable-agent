"""Signing primitives: Ed25519 over DSSE envelopes, canonical JSON, Merkle trees."""
import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# One key per role, so a signature says who vouched for what.
ROLES = ("receipt", "corpus", "sandbox", "fares", "release")


def canon(obj) -> bytes:
    """Stable JSON bytes: sorted keys, no whitespace, UTF-8. We only sign what we serialise here."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def sha256(data) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding. Binds the payload type into the signature."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


class Signer:
    def __init__(self, role: str, key: Ed25519PrivateKey):
        self.role, self._key = role, key
        self.public = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        self.keyid = sha256(self.public)[:16]

    @classmethod
    def load(cls, role: str, keys_dir: Path) -> "Signer":
        return cls(role, ser.load_pem_private_key((keys_dir / f"{role}.pem").read_bytes(), password=None))

    def sign(self, kind: str, statement: dict) -> dict:
        ptype = f"application/vnd.proofagent.{kind}+json"
        payload = canon(statement)
        sig = self._key.sign(pae(ptype, payload))
        return {
            "payloadType": ptype,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": self.keyid, "sig": base64.b64encode(sig).decode()}],
        }


def open_unverified(envelope: dict) -> dict:
    return json.loads(base64.b64decode(envelope["payload"]))


def ensure_keys(keys_dir: Path) -> dict:
    """Create any missing keys and return the public trust root (safe to publish)."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(keys_dir, 0o700)
    trust = {}
    for role in ROLES:
        path = keys_dir / f"{role}.pem"
        if not path.exists():
            pem = Ed25519PrivateKey.generate().private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        s = Signer.load(role, keys_dir)
        trust[s.keyid] = {"role": role, "alg": "ed25519", "public_key": base64.b64encode(s.public).decode()}
    return {"schema": "proofagent.trust/v1", "keys": trust}


# --- Merkle tree: leaves are prefixed 0x00 and nodes 0x01, so neither can pose as the other ---

def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle(leaves: list[bytes]) -> tuple[str, list[list[list[str]]]]:
    """Return (root, proofs). Each proof is [[side, sibling_hex], ...] from leaf to root."""
    level = [_leaf(x) for x in leaves]
    groups = [[i] for i in range(len(leaves))]
    proofs = [[] for _ in leaves]
    while len(level) > 1:
        nxt, ngroups = [], []
        for i in range(0, len(level), 2):
            if i + 1 == len(level):  # odd one out moves up unchanged
                nxt.append(level[i]); ngroups.append(groups[i])
                continue
            for leaf in groups[i]:
                proofs[leaf].append(["right", level[i + 1].hex()])
            for leaf in groups[i + 1]:
                proofs[leaf].append(["left", level[i].hex()])
            nxt.append(_node(level[i], level[i + 1])); ngroups.append(groups[i] + groups[i + 1])
        level, groups = nxt, ngroups
    return level[0].hex(), proofs
