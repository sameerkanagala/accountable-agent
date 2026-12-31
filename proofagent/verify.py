"""Independent receipt verifier.

Deliberately imports nothing from the rest of this project: only the standard library
and `cryptography`. Copy this one file, plus a trust.json you obtained separately, and
you can check a receipt with no access to the agent, its corpus or its database.

    python verify.py receipt.json --trust trust.json [--question "..." --salt ...]
"""
import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = "2.2.0"  # reads receipt formats v1 and v2
OK, FAIL, NOTE = "ok", "fail", "note"


def _canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _sha(d) -> str:
    return hashlib.sha256(d.encode() if isinstance(d, str) else d).hexdigest()


def _numbers(t: str) -> set[str]:
    return set(re.findall(r"\d+(?:\.\d+)?", re.sub(r"(?<=\d),(?=\d{3})", "", t)))


def _rulebook(s: dict) -> str:
    name = f"rulebook v{s['version']}" if "version" in s else "rulebook"
    return name + (f" with simulated change {s['edit']}" if s.get("edit") else "") + f", {s['root'][:10]}"


def _time(s: str) -> float:
    return datetime.fromisoformat(s).timestamp()


class Bad(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Bad(msg)


def open_envelope(env: dict, kind: str, roles: tuple, trust: dict) -> tuple[dict, str]:
    """Check the signature, and that this kind of statement was signed by a key allowed to make it."""
    ptype = f"application/vnd.proofagent.{kind}+json"
    need(env.get("payloadType") == ptype, f"expected a {kind} statement")
    payload = base64.b64decode(env["payload"], validate=True)
    t = ptype.encode()
    message = b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)
    for sig in env["signatures"]:
        key = trust["keys"].get(sig["keyid"])
        if not key or key["role"] not in roles:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key"])).verify(
                base64.b64decode(sig["sig"]), message)
            return json.loads(payload), key["role"]
        except InvalidSignature:
            raise Bad(f"the {kind} signature does not match its contents") from None
    raise Bad(f"no trusted {' or '.join(roles)} key signed this {kind}")


def _merkle_ok(leaf: dict, proof: list, root: str) -> bool:
    h = hashlib.sha256(b"\x00" + _canon(leaf)).digest()
    for side, sib in proof:
        pair = bytes.fromhex(sib) + h if side == "left" else h + bytes.fromhex(sib)
        h = hashlib.sha256(b"\x01" + pair).digest()
    return h.hex() == root


def verify(envelope: dict, trust: dict, question: str | None = None, salt: str | None = None,
           embedder=None) -> dict:
    checks = []

    def check(cid, label, fn):
        try:
            res = fn()
            status, detail = res if isinstance(res, tuple) else (OK, res or "")
        except Bad as e:
            status, detail = FAIL, str(e)
        except Exception as e:  # a malformed receipt is a failed receipt, never a crash
            status, detail = FAIL, f"malformed: {type(e).__name__}"
        checks.append({"id": cid, "label": label, "status": status, "detail": detail})
        return status != FAIL

    box = {}

    def signature():
        box["r"], _ = open_envelope(envelope, "receipt", ("receipt", "agent"), trust)
        need(box["r"]["schema"] in ("proofagent.receipt/v1", "proofagent.receipt/v2"), "unknown receipt version")
        return f"signed, sha256 {_sha(base64.b64decode(envelope['payload']))[:10]}"

    if not check("signature", "Receipt is unaltered", signature):
        return {"verified": False, "checks": checks, "receipt": None}
    r = box["r"]
    answered, v2 = r["outcome"] == "answered", r["schema"].endswith("/v2")

    def answer():
        a = r["answer"]
        need(_sha(a["text"]) == a["sha256"], "answer text does not match its hash")
        need(not answered or a["text"] == " ".join(c["text"] for c in a["claims"]), "answer text is not made of its claims")
        need(answered or not a["claims"], "a withheld answer still carries claims")
        return f"{len(a['claims'])} claims" if answered else "withheld"

    def release():
        need(r["release"], "no release statement: nobody approved this build")
        rel, _ = open_envelope(r["release"], "release", ("release",), trust)
        p = r["policy"]
        need(_sha(_canon(p["body"])) == p["sha256"], "policy does not match its hash")
        build = r["agent"]["build"]
        if v2:
            need(rel["schema"] == "proofagent.release/v2", "the approval is in an older format than the receipt")
            box["rel"] = rel
            need((p["id"], p["version"]) == (p["body"]["id"], p["body"]["version"]), "policy version is misstated")
            if "key_service" in rel["components"]:  # older receipts were signed by the agent itself
                want, got = rel["components"]["key_service"], r.get("signer") or {}
                need((got.get("version"), got.get("sha256")) == (want["version"], want["sha256"]), "it wasn't signed through the approved key service")
            pairs = [("agent build", build, rel["components"]["build"]), ("policy", p, rel["policies"].get(p["id"])),
                     ("answerer", r["agent"]["brain"], rel["components"]["answerer"]),
                     ("redactor", r["redactor"], rel["components"]["redactor"]),
                     ("embedding model", r["embedder"], rel["components"]["embedder"])]
            for name, got, want in pairs:
                need(want and got.get("commit") == want.get("commit"), f"{name} came from a different commit than the one approved")
                need(want and (got["version"], got["sha256"]) == (want["version"], want["sha256"]), f"{name} is not the approved one")
        else:
            for name, got, want in (("agent build", build["sha256"], rel["build_sha256"]),
                                    ("policy", p["sha256"], rel["policies"].get(p["body"]["id"])),
                                    ("redactor", r["redactor"]["sha256"], rel["redactor_sha256"]),
                                    ("embedding model", r["embedder"]["sha256"], rel["embedder_sha256"])):
                need(got == want, f"{name} is not the approved one")
        return f"build {build['version']} {build['sha256'][:10]}, policy {p['body']['id']} v{p['body']['version']} {p['sha256'][:10]}"

    def corpus():
        idx, r1 = open_envelope(r["corpus"]["index"], "snapshot", ("corpus", "sandbox"), trust)
        head, r2 = open_envelope(r["corpus"]["head"], "snapshot", ("corpus", "sandbox"), trust)
        need(idx["scope"] == r1 and head["scope"] == r2, "snapshot scope does not match its key")
        scope = "sandbox" if "sandbox" in (r1, r2) else "official"
        need(r["scope"] == scope, "receipt misstates where its corpus came from")
        need(not v2 or all(s["schema"] == "proofagent.snapshot/v2" for s in (idx, head)), "rulebook has no version")
        box["idx"], box["head"] = idx, head
        if scope == "sandbox":
            return NOTE, f"searched {_rulebook(idx)}; published {_rulebook(head)}; simulated changes are not official policy"
        return f"official {_rulebook(idx)}"

    def sections():
        ss = r["evidence"]["sections"]
        for s in ss:
            leaf = s["leaf"]
            where = f"{leaf['doc']} v{leaf['version']} #{leaf['section']}"
            need(_sha(s["text"]) == leaf["sha256"], f"text of {where} does not match its hash")
            need(_merkle_ok(leaf, s["proof"], box["idx"]["root"]), f"{where} is not in the signed corpus")
            need(box["idx"]["docs"][leaf["doc"]]["version"] == leaf["version"], f"{where} has the wrong version")
        return ", ".join(f"{s['leaf']['doc']} v{s['leaf']['version']} #{s['leaf']['section']}" for s in ss) or "none cited"

    def tools():
        box["tools"], out = {}, []
        for t in r["evidence"]["tools"]:
            st, _ = open_envelope(t["attestation"], "tool-result", ("fares",), trust)
            need(st["request_id"] == r["receipt_id"], "live data was fetched for a different answer")
            if v2:
                want, got = box["rel"]["components"]["live_data_server"], st["server"]
                need((got["version"], got["source_sha256"]) == (want["version"], want["sha256"]), "the live data server is not the approved one")
            box["tools"][t["ref"]] = st
            out.append(f"{st['server']['name']} v{st['server']['version']} {st['tool']} at {st['observed_at'][11:19]} UTC")
        return ", ".join(out) or "none used"

    def grounded():
        text = {s["ref"]: s["text"] for s in r["evidence"]["sections"]}
        for c in r["answer"]["claims"]:
            ref = c["evidence"]
            if ref in text:
                need(c.get("quote") and c["quote"] in text[ref], "a quote is not in its cited section")
                src = text[ref]
            else:
                need(ref in box["tools"], "a claim cites a source that is not in the receipt")
                src = _canon(box["tools"][ref]["result"]).decode()
            need(_numbers(c["text"]) <= _numbers(src), "a claim uses a number that is not in its source")
        return "quotes and figures found in their sources" if answered else "nothing claimed"

    def policy():
        """Re-derive each gate from the evidence, rather than trusting the recorded results."""
        body, issued = r["policy"]["body"], _time(r["issued_at"])
        recorded = {d["rule"]: d for d in r["policy"]["decisions"]}
        ev = r["evidence"]
        behind = {k for k, d in box["head"]["docs"].items() if box["idx"]["docs"].get(k) != d}
        cited = {s["leaf"]["doc"] for s in ev["sections"]}
        need({d["doc"] for d in r["corpus"]["behind"]} == behind, "receipt misreports which documents were behind")
        late = behind & cited if ev["sections"] or ev["tools"] else behind
        need(recorded["index_current"]["pass"] == (not late), "index freshness was recorded wrongly")
        seen = {(x["doc"], x["version"], x["section"], x["score"]) for q in r["searches"] for x in q["results"]}
        for s in ev["sections"]:
            l = s["leaf"]
            need((l["doc"], l["version"], l["section"], s["score"]) in seen, "a cited score is not in the search record")
        if answered:
            need(r["answer"]["claims"], "answered without any claims")
            need(all(s["score"] >= body["retrieval"]["min_cosine"] for s in ev["sections"]), "a source is below the cosine limit")
            for st in box["tools"].values():
                need(issued - _time(st["observed_at"]) <= body["freshness"]["max_tool_age_s"], "live data was too old")
            need(all(d["pass"] or d["on_fail"] == "note" for d in r["policy"]["decisions"]), "answered despite a blocking failure")
            need(not late or body["freshness"]["on_stale_index"] == "serve", "answered from an outdated index against policy")
        else:
            need(any(not d["pass"] for d in r["policy"]["decisions"]), "withheld without a reason")
        if late and answered:
            return NOTE, f"answered from an outdated index ({', '.join(sorted(late))}); this policy allows it"
        fresh = [] if late else [f"searched the latest {_rulebook(box['idx'])}" if not behind else "cited documents are the latest published"]
        fresh += [f"live data {max(0, issued - _time(st['observed_at'])):.1f}s old, limit {body['freshness']['max_tool_age_s']}s" for st in box["tools"].values()]
        return f"{len(recorded)} rules re-checked; " + "; ".join(fresh or ["held because a newer rule is not searchable yet"]) + ("" if answered else f", stopped by {r['withheld_because']}")

    check("answer", "Answer matches its hash", answer)
    check("release", "Build and policy were approved", release)
    if check("corpus", "Rulebook is signed", corpus):
        check("sections", "Cited sections are in that rulebook", sections)
        if check("tools", "Live data is signed by its source", tools):
            check("grounded", "Claims match their sources", grounded)
            check("policy", "Freshness and answer policy was followed", policy)

    try:
        envs = [envelope, r["release"], r["corpus"]["index"], r["corpus"]["head"], *(t["attestation"] for t in r["evidence"]["tools"])]
        old = [k for e in envs for s in e["signatures"] if (k := trust["keys"].get(s["keyid"], {})).get("retired_at")]
    except (KeyError, TypeError, AttributeError):
        old = []  # malformed: the checks above have already failed it
    if old:
        def retired():
            need(all(_time(r["issued_at"]) < _time(k["retired_at"]) for k in old), "signed with a key after it was retired")
            return NOTE, "signed with keys that have since been retired"
        check("keys", "Keys were in use at the time", retired)

    if question is not None and salt is not None:
        check("question", "Your question is the one asked", lambda: need(
            _sha(f"{salt}:{question}") == r["question"]["commitment"], "question or salt does not match"))
    if embedder is not None:
        def rescore():
            need(embedder.sha256 == r["embedder"]["sha256"], "this machine has a different embedding model")
            for s in r["evidence"]["sections"]:
                v = embedder.encode([s["query"], f"{s['leaf']['title']}. {s['text']}"])
                need(abs(float(v[0] @ v[1]) - s["score"]) < 1e-3, f"score for #{s['leaf']['section']} does not reproduce")
            return "recomputed from the receipt alone"
        check("rescore", "Similarity scores reproduce", rescore)

    return {"verified": all(c["status"] != FAIL for c in checks), "checks": checks, "receipt": r}


def verify_chain(envelopes: list[dict]) -> str | None:
    """Return a problem description, or None if the receipts form an unbroken sequence."""
    prev = None
    for env in envelopes:
        payload = base64.b64decode(env["payload"])
        r = json.loads(payload)
        if prev and (r["seq"] != prev[0] + 1 or r["prev"] != prev[1]):
            return f"receipt {r['seq']} does not follow receipt {prev[0]}: something was removed or reordered"
        prev = (r["seq"], _sha(payload))
    return None


def verify_rulebook(bundle: dict, trust: dict) -> dict:
    """Recompute every section, document and rulebook hash from the text itself."""
    st, role = open_envelope(bundle["envelope"], "snapshot", ("corpus", "sandbox"), trust)
    level, docs = [], {}
    for d in sorted(bundle["docs"], key=lambda d: d["doc"]):
        parts = [[s["id"], s["title"], _sha(s["text"])] for s in d["sections"]]
        docs[d["doc"]] = {"version": d["version"], "sha256": _sha(_canon([d["doc"], d["title"], d["version"], d["effective_from"], parts]))}
        level += [hashlib.sha256(b"\x00" + _canon({"doc": d["doc"], "version": d["version"], "effective_from": d["effective_from"],
                                                   "section": i, "title": t, "sha256": h})).digest() for i, t, h in parts]
    need(docs == st["docs"], "a document does not match its signed hash")
    while len(level) > 1:
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
    need(level[0].hex() == st["root"], "the rulebook does not match its signed hash")
    return st


def report(result: dict) -> str:
    marks = {OK: "PASS", FAIL: "FAIL", NOTE: "NOTE"}
    lines = [f"  {marks[c['status']]}  {c['label']}" + (f" ({c['detail']})" if c["detail"] else "") for c in result["checks"]]
    return "\n".join([*lines, "", "VERIFIED" if result["verified"] else "NOT VERIFIED"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Verify a proof-agent receipt offline.")
    ap.add_argument("receipt", nargs="?", help="one receipt, or a downloaded list of them")
    ap.add_argument("--rulebook", help="a downloaded rulebook, to check its text against its signed hash")
    ap.add_argument("--version", action="version", version=VERSION)
    ap.add_argument("--trust", required=True, help="public keys, obtained separately from the receipt")
    ap.add_argument("--question", help="original wording, to check it against the receipt")
    ap.add_argument("--salt")
    a = ap.parse_args(argv)
    if not a.receipt and not a.rulebook:
        ap.error("give a receipt, a --rulebook, or both")
    with open(a.trust, encoding="utf-8") as f:
        trust = json.load(f)
    book = None
    if a.rulebook:
        with open(a.rulebook, encoding="utf-8") as f:
            try:
                book = verify_rulebook(json.load(f), trust)
            except (Bad, KeyError, TypeError, ValueError) as e:
                print(f"RULEBOOK NOT VERIFIED: {e}")
                return 1
        print(f"RULEBOOK VERIFIED: {book['scope']} {_rulebook(book)}\n")
        if not a.receipt:
            return 0
    with open(a.receipt, encoding="utf-8") as f:
        data = json.load(f)
    items = data if isinstance(data, list) else [data]
    good = True
    for item in items:
        env = item.get("envelope", item)
        res = verify(env, trust, a.question, a.salt or item.get("salt"))
        good &= res["verified"]
        if res["receipt"]:
            if book:
                used = json.loads(base64.b64decode(res["receipt"]["corpus"]["index"]["payload"]))["root"]
                print("Uses this rulebook: " + ("yes" if used == book["root"] else f"no, it used {used[:10]}"))
            print(f"Receipt {res['receipt']['receipt_id']}\n  {res['receipt']['answer']['text']}\n")
        print(report(res) + "\n")
    if len(items) > 1 and good:
        problem = verify_chain([i.get("envelope", i) for i in items])
        print(f"Sequence: {problem or 'unbroken'}")
        good = problem is None
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
