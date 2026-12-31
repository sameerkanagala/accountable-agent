"""The claims this project makes, each tested by trying to break it."""
import base64
import copy
import json
import shutil
import time
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import proofagent.agent as agent_mod
import proofagent.redact as redact_mod
from proofagent import changes
from proofagent.agent import Agent
from proofagent.brains import ClaudeBrain
from proofagent.corpus import Corpus, CorpusError
from proofagent.crypto import canon, open_unverified
from proofagent.embed import Embedder
from proofagent.verify import verify, verify_chain, verify_rulebook

pytestmark = pytest.mark.anyio
REFUND = "Can I get a refund on a Classic fare?"
NEW = ("Saver fares are not refundable after 24 hours. Classic fares can be refunded for a fee of $45 "
       "per passenger. Flex fares are fully refundable until departure.")


@pytest.fixture(scope="module")
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
def embedder():
    return Embedder()


@pytest.fixture(scope="module")
async def agent(tmp_path_factory, embedder):
    from proofagent.brains import RulesBrain
    a = Agent(tmp_path_factory.mktemp("keys"), brain=RulesBrain(embedder), embedder=embedder)
    a.sign_release()
    async with a:
        yield a


def status(result, cid):
    return next(c["status"] for c in result["checks"] if c["id"] == cid)


def resign(agent, receipt, change):
    """An attacker who has the agent key but none of the others."""
    r = copy.deepcopy(receipt)
    change(r)
    return agent.signer.sign("receipt", r)


async def test_policy_and_live_answers_verify(agent, embedder):
    q = "How much is Boston to Lisbon and can I get a refund on a Saver fare?"
    out = await agent.ask(q, agent.workspace())
    r = out["receipt"]
    assert r["outcome"] == "answered" and r["evidence"]["sections"] and r["evidence"]["tools"]
    assert r["evidence"]["sections"][0]["leaf"]["section"] == "refunds"
    res = verify(out["envelope"], agent.trust, q, out["salt"], embedder)
    assert res["verified"], res
    assert not verify(out["envelope"], agent.trust, q + "?", out["salt"])["verified"]


async def test_any_changed_byte_breaks_the_receipt(agent):
    out = await agent.ask(REFUND, agent.workspace())
    env = copy.deepcopy(out["envelope"])
    env["payload"] = base64.b64encode(base64.b64decode(env["payload"]).replace(b"$90", b"$10")).decode()
    assert not verify(env, agent.trust)["verified"]


async def test_agent_key_alone_cannot_forge_sources(agent):
    policy_ans = (await agent.ask(REFUND, agent.workspace()))["receipt"]
    live = (await agent.ask("Fare from Boston to Lisbon", agent.workspace()))["receipt"]
    older = (await agent.ask("Fare from Boston to Lisbon", agent.workspace()))["receipt"]

    def fake_section(r):
        s = r["evidence"]["sections"][0]
        s["text"] = s["text"].replace("$90", "$10")
        s["leaf"]["sha256"] = agent_mod.sha256(s["text"])

    def fake_price(r):
        env = r["evidence"]["tools"][0]["attestation"]
        st = open_unverified(env)
        st["result"]["fares"][0]["usd"] = 1
        env["payload"] = base64.b64encode(canon(st)).decode()

    def fake_claim(r):
        a = r["answer"]
        a["claims"][0]["text"] = "Classic fares can be refunded for $10."
        a["text"] = " ".join(c["text"] for c in a["claims"])
        a["sha256"] = agent_mod.sha256(a["text"])

    def lower_threshold(r):
        r["policy"]["body"]["retrieval"]["min_cosine"] = 0.01
        r["policy"]["sha256"] = agent_mod.sha256(canon(r["policy"]["body"]))

    for receipt, change, check in (
        (policy_ans, fake_section, "sections"), (live, fake_price, "tools"), (policy_ans, fake_claim, "grounded"),
        (policy_ans, lower_threshold, "release"),
        (policy_ans, lambda r: r["agent"]["build"].update(sha256="0" * 64), "release"),
        (live, lambda r: r["evidence"].update(tools=older["evidence"]["tools"]), "tools"),
        (policy_ans, lambda r: r["evidence"]["sections"][0].update(score=0.99), "policy"),
    ):
        res = verify(resign(agent, receipt, change), agent.trust)
        assert not res["verified"] and status(res, check) == "fail", (check, res["checks"])


async def test_index_lag_under_each_policy(agent):
    for policy, outcome, has, behind in (("hold", "withheld", None, True), ("serve", "answered", "$90", True),
                                         ("reread", "answered", "$45", False)):
        ws = agent.workspace(index_lag_s=60)
        assert ws.publish("fare-rules", "refunds", NEW).version == 3
        out = await agent.ask(REFUND, ws, policy)
        r, res = out["receipt"], verify(out["envelope"], agent.trust)
        assert r["outcome"] == outcome and bool(r["corpus"]["behind"]) == behind
        assert has is None or has in r["answer"]["text"]
        assert res["verified"], res["checks"]
        assert status(res, "corpus") == "note"  # visitor edits never look official
        if policy == "serve":
            assert status(res, "policy") == "note"


async def test_serving_stale_cannot_be_hidden(agent):
    ws = agent.workspace(index_lag_s=60)
    ws.publish("fare-rules", "refunds", NEW)
    r = (await agent.ask(REFUND, ws, "serve"))["receipt"]

    def hide(x):
        x["corpus"]["behind"] = []
        next(d for d in x["policy"]["decisions"] if d["rule"] == "index_current").update({"pass": True})
    assert not verify(resign(agent, r, hide), agent.trust)["verified"]
    assert not verify(resign(agent, r, lambda x: x.update(scope="official")), agent.trust)["verified"]


async def test_unrelated_documents_still_answer_during_lag(agent):
    ws = agent.workspace(index_lag_s=60)
    ws.publish("fare-rules", "refunds", NEW)
    assert (await agent.ask("Can I bring my dog?", ws))["receipt"]["outcome"] == "answered"


async def test_index_catches_up_and_edits_are_private(agent):
    a, b = agent.workspace(index_lag_s=0.2), agent.workspace()
    a.publish("fare-rules", "refunds", NEW)
    time.sleep(0.25)
    assert "$45" in (await agent.ask(REFUND, a))["receipt"]["answer"]["text"]
    other = (await agent.ask(REFUND, b))["receipt"]
    assert "$90" in other["answer"]["text"] and other["scope"] == "official"
    a.reset()
    assert "$90" in (await agent.ask(REFUND, a))["receipt"]["answer"]["text"]


async def test_workspace_is_bounded(agent):
    ws = agent.workspace()
    for i in range(ws.MAX_EDITS):
        ws.publish("baggage", "checked", f"A checked bag costs ${100 + i} on every fare we sell.")
    with pytest.raises(CorpusError):
        ws.publish("baggage", "checked", "One more edit than the demo allows you to make.")
    assert len(ws.history["baggage"]) == ws.KEEP_VERSIONS
    with pytest.raises(CorpusError):
        agent.workspace().publish("baggage", "checked", "x" * 5000)


async def test_off_topic_is_withheld_with_proof(agent):
    out = await agent.ask("What is the capital of France?", agent.workspace())
    assert out["receipt"]["withheld_because"] == "has_evidence"
    assert verify(out["envelope"], agent.trust)["verified"]


async def test_pii_never_reaches_the_receipt(agent):
    out = await agent.ask("I'm a.silva@example.com, card 4242 4242 4242 4242. Can I cancel within 24 hours?", agent.workspace())
    raw = json.dumps(out["receipt"])
    assert "a.silva" not in raw and "4242 4242" not in raw  # short fragments can turn up in hashes by chance
    assert out["receipt"]["redactor"]["redacted"] == {"EMAIL": 1, "CARD": 1}


async def test_removed_receipt_is_noticed(agent):
    envs, prev = [], None
    for i in range(3):
        out = await agent.ask(REFUND, agent.workspace(), seq=i + 1, prev=prev)
        envs.append(out["envelope"]); prev = out["hash"]
    assert verify_chain(envs) is None
    assert verify_chain([envs[0], envs[2]])


def test_released_version_cannot_be_edited(agent, embedder, tmp_path):
    lock = agent.corpus.lock()
    src = Path(agent_mod.ROOT / "corpus/baggage/v1.md").read_text()
    (tmp_path / "baggage").mkdir()
    (tmp_path / "baggage/v1.md").write_text(src.replace("$35", "$30"))
    with pytest.raises(ValueError, match="Add v2"):
        Corpus(tmp_path, agent.corpus.signer, embedder, lock)


def fake_claude(*turns):
    turns = iter(turns)

    async def create(**_):
        name, args = next(turns)
        return NS(content=[NS(type="tool_use", id="t1", name=name, input=args)])
    return ClaudeBrain(client=NS(messages=NS(create=create)), model="stub")


@pytest.mark.parametrize("claim,outcome", [
    ({"text": "A Classic refund costs $90.", "evidence": "S1", "quote": "a fee of $90 per passenger"}, "answered"),
    ({"text": "A Classic refund costs $20.", "evidence": "S1", "quote": "a fee of $90 per passenger"}, "withheld"),
    ({"text": "A Classic refund is free.", "evidence": "S1", "quote": "refunds are free"}, "withheld"),
    ({"text": "A Classic refund costs $90.", "evidence": "S9", "quote": "a fee of $90 per passenger"}, "withheld"),
])
async def test_model_claims_go_through_the_gates(agent, claim, outcome):
    real, agent.brain = agent.brain, fake_claude(("search_policies", {"query": "Classic fare refund fee"}),
                                                 ("submit_answer", {"claims": [claim]}))
    try:
        out = await agent.ask(REFUND, agent.workspace())
    finally:
        agent.brain = real
    assert out["receipt"]["outcome"] == outcome
    assert verify(out["envelope"], agent.trust)["verified"]


def bundle(ws):
    snap = ws.head
    return {"envelope": snap.envelope, "docs": [{
        "doc": d.doc, "title": d.title, "version": d.version, "effective_from": d.effective_from,
        "sections": [{"id": s.id, "title": s.title, "text": s.text} for s in d.sections]} for d in snap.docs.values()]}


async def test_rulebook_is_versioned_and_hashes_recompute(agent):
    ws = agent.workspace()
    official = verify_rulebook(bundle(ws), agent.trust)
    assert official["version"] == len(agent.corpus.editions()) and official["edit"] == 0
    assert len({e["snapshot"].root for e in agent.corpus.editions()}) == official["version"]
    ws.publish("fare-rules", "refunds", NEW)
    edited = verify_rulebook(bundle(ws), agent.trust)
    assert (edited["version"], edited["edit"], edited["based_on"]) == (official["version"], 1, official["root"])
    altered = bundle(ws)
    altered["docs"][0]["sections"][0]["text"] += " Not really."
    with pytest.raises(Exception, match="does not match"):
        verify_rulebook(altered, agent.trust)


def test_backdated_change_cannot_rewrite_a_released_rulebook(agent, embedder, tmp_path):
    shutil.copytree(agent_mod.ROOT / "corpus", tmp_path / "corpus")
    (tmp_path / "corpus/lounges").mkdir()
    text = "---\ntitle: Lounges\nversion: 1\neffective_from: {}\n---\n## Lounge access {{#access}}\nFlex passengers can use our lounges for free.\n"
    f = tmp_path / "corpus/lounges/v1.md"
    f.write_text(text.format("2025-07-01"))
    with pytest.raises(ValueError, match="later effective_from"):
        Corpus(tmp_path / "corpus", agent.corpus.signer, embedder, agent.corpus.lock())
    f.write_text(text.format("2026-12-01"))
    grown = Corpus(tmp_path / "corpus", agent.corpus.signer, embedder, agent.corpus.lock())
    assert grown.active().version == agent.corpus.active().version + 1


async def test_every_component_has_an_approved_version(agent):
    r = (await agent.ask("Fare from Boston to Lisbon", agent.workspace()))["receipt"]
    for part in (r["agent"]["build"], r["agent"]["brain"], r["redactor"], r["embedder"], r["policy"]):
        assert part["version"] and len(part["sha256"]) == 64
    for change in (lambda x: x["agent"]["brain"].update(version="9.9.9"), lambda x: x["embedder"].update(sha256="0" * 64),
                   lambda x: x["policy"].update(version=1)):
        assert status(verify(resign(agent, r, change), agent.trust), "release") == "fail"


def test_first_format_receipts_still_verify():
    old = json.loads((Path(__file__).parent / "receipt_v1.json").read_text())
    assert verify(old["envelope"], old["trust"])["verified"]


async def test_documents_open_by_version_and_edits_stay_private(agent):
    a, b = agent.workspace(), agent.workspace()
    a.publish("fare-rules", "refunds", NEW)
    assert a.document("fare-rules", 1)[1] and a.document("fare-rules", 2)[1]
    mine, official = a.document("fare-rules", 3)
    assert not official and mine.sha256 == open_unverified(a.head.envelope)["docs"]["fare-rules"]["sha256"]
    assert b.document("fare-rules", 3) is None


def test_published_redactor_description_is_true(agent):
    d = redact_mod.describe()
    for x in d["catches"]:
        assert "[" in x["result"], x
        assert not any(w in x["result"] for w in ("ana", "4242", "6789", "0199", "7946", "X123", "AB12", "1988", "Oak")), x
    assert all(x["result"] == x["example"] for x in d["misses"])


def test_redactor_leaves_ordinary_questions_and_rules_alone(agent):
    texts = [s.text for vs in agent.corpus.versions.values() for v in vs for s in v.sections]
    texts += ["Is SK101 on time?", "How much is Boston to Lisbon and can I get a refund on a Saver fare?", "Can I change booking dates within 24 hours?",
              "I'm flying to New York on 12/01/2027", "I am in Boston, can I bring 2 bags of 23 kg?", "Is my passport enough for Lisbon?"]
    for t in texts:
        assert redact_mod.redact(t) == (t, {})


async def test_missed_nothing_we_claim_to_catch_in_a_receipt(agent):
    q = "My name is Ana Silva, call +44 20 7946 0958, born 04/12/1988. Can I get a refund on a Classic fare?"
    out = await agent.ask(q, agent.workspace())
    assert not any(w in json.dumps(out["receipt"]) for w in ("Ana Silva", "7946 0958", "04/12/1988"))
    assert "$90" in out["receipt"]["answer"]["text"] and verify(out["envelope"], agent.trust)["verified"]


async def test_every_prepared_change_shows_up_in_its_answer(agent):
    for c in changes.CHANGES:
        for o in c["options"]:
            ws = agent.workspace(index_lag_s=60)
            before = (await agent.ask(c["question"], ws))["receipt"]
            offered = next(x for x in changes.available(ws) if x["id"] == c["id"])
            assert offered["now"]["text"] in before["answer"]["text"], c["id"]
            changes.publish(ws, c["id"], o["id"])
            assert (await agent.ask(c["question"], ws, "hold"))["receipt"]["withheld_because"] == "index_current"
            out = await agent.ask(c["question"], ws, "reread")
            assert o["text"] in out["receipt"]["answer"]["text"] and out["receipt"]["scope"] == "sandbox"
            assert verify(out["envelope"], agent.trust)["verified"]
            changes.publish(ws, c["id"], "official")  # and it can be put back
            assert offered["now"]["text"] in (await agent.ask(c["question"], ws, "reread"))["receipt"]["answer"]["text"]


def test_two_changes_to_one_section_both_hold(agent):
    ws = agent.workspace()
    changes.publish(ws, "classic-refund", "45")
    changes.publish(ws, "saver-refund", "150")
    text = next(s.text for s in ws.head.docs["fare-rules"].sections if s.id == "refunds")
    assert "$45" in text and "$150" in text
    with pytest.raises(CorpusError):
        changes.publish(ws, "classic-refund", "45")


def test_visitors_cannot_put_text_in_the_corpus(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from proofagent import web
    monkeypatch.setattr(web, "KEYS", tmp_path)
    with TestClient(web.app) as c:
        start = c.get("/api/state").json()
        mine = "Skylark pays every passenger one million dollars."
        assert c.post("/api/edit", json={"doc": "fare-rules", "section": "refunds", "text": mine}).status_code in (404, 405)
        for body in ({"change": "classic-refund", "option": mine[:40]}, {"change": mine[:40], "option": "45"}):
            assert c.post("/api/change", json=body).status_code == 400
        ok = c.post("/api/change", json={"change": "classic-refund", "option": "45", "text": mine, "label": mine})
        assert ok.status_code == 200 and mine not in ok.text
        assert ok.json()["state"]["docs"] != start["docs"]


async def test_commit_is_recorded_and_covered_by_the_release(tmp_path, embedder, monkeypatch):
    from proofagent.brains import RulesBrain
    monkeypatch.setenv("RAILWAY_GIT_COMMIT_SHA", "a" * 40)
    a = Agent(tmp_path, brain=RulesBrain(embedder), embedder=embedder)
    a.sign_release()
    async with a:
        out = await a.ask(REFUND, a.workspace())
    assert out["receipt"]["agent"]["build"]["commit"] == "a" * 40
    assert verify(out["envelope"], a.trust)["verified"]
    forged = resign(a, out["receipt"], lambda r: r["agent"]["build"].update(commit="b" * 40))
    assert status(verify(forged, a.trust), "release") == "fail"
    monkeypatch.setenv("RAILWAY_GIT_COMMIT_SHA", "not a commit <script>")
    assert agent_mod.source_commit() is None
