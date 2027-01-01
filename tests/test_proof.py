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
import proofagent.release as release_mod
from proofagent import changes
from proofagent.agent import Agent
from proofagent.brains import ClaudeBrain
from proofagent.corpus import Corpus, CorpusError
from proofagent.crypto import Signer, canon, open_unverified
from proofagent.embed import Embedder
from proofagent.keeper_client import KeeperClient, KeeperRefused, KeeperUnavailable, connect
from proofagent.verify import verify, verify_chain, verify_rulebook

pytestmark = pytest.mark.anyio
REFUND = "Can I get a refund on a Classic fare?"


@pytest.fixture(scope="module")
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
def embedder():
    return Embedder()


@pytest.fixture(scope="module")
async def agent(tmp_path_factory, embedder):
    from proofagent.brains import RulesBrain
    keys = tmp_path_factory.mktemp("keys")
    async with connect(keys) as keeper:  # a real key service, in its own process
        a = Agent(keeper, brain=RulesBrain(embedder), embedder=embedder)
        await a.refresh()
        a.test_keys = keys  # for the tests only: the agent itself never learns where the keys are
        yield a


def status(result, cid):
    return next(c["status"] for c in result["checks"] if c["id"] == cid)


def resign(agent, receipt, change):
    """Someone who stole the receipt key but none of the others."""
    r = copy.deepcopy(receipt)
    change(r)
    return Signer.load("receipt", agent.test_keys).sign("receipt", r)


async def change(agent, ws, which="classic-refund", option="45"):
    return (await agent.publish(ws, which, option))[0]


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
        ws, new = await agent.publish(ws, "classic-refund", "45")
        assert new.version == 3
        out = await agent.ask(REFUND, ws, policy)
        r, res = out["receipt"], verify(out["envelope"], agent.trust)
        assert r["outcome"] == outcome and bool(r["corpus"]["behind"]) == behind
        assert has is None or has in r["answer"]["text"]
        assert res["verified"], res["checks"]
        assert status(res, "corpus") == "note"  # visitor edits never look official
        if policy == "serve":
            assert status(res, "policy") == "note"


async def test_serving_stale_cannot_be_hidden(agent):
    ws = await change(agent, agent.workspace(index_lag_s=60))
    r = (await agent.ask(REFUND, ws, "serve"))["receipt"]

    def hide(x):
        x["corpus"]["behind"] = []
        next(d for d in x["policy"]["decisions"] if d["rule"] == "index_current").update({"pass": True})
    assert not verify(resign(agent, r, hide), agent.trust)["verified"]
    assert not verify(resign(agent, r, lambda x: x.update(scope="official")), agent.trust)["verified"]


async def test_unrelated_documents_still_answer_during_lag(agent):
    ws = await change(agent, agent.workspace(index_lag_s=60))
    assert (await agent.ask("Can I bring my dog?", ws))["receipt"]["outcome"] == "answered"


async def test_index_catches_up_and_edits_are_private(agent):
    a, b = agent.workspace(index_lag_s=0.2), agent.workspace()
    a = await change(agent, a)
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
        Corpus(tmp_path, embedder, lock)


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
    ws = await change(agent, ws)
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
        Corpus(tmp_path / "corpus", embedder, agent.corpus.lock())
    f.write_text(text.format("2026-12-01"))
    grown = Corpus(tmp_path / "corpus", embedder, agent.corpus.lock())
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
    a = await change(agent, a)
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
            ws = await change(agent, ws, c["id"], o["id"])
            assert (await agent.ask(c["question"], ws, "hold"))["receipt"]["withheld_because"] == "index_current"
            out = await agent.ask(c["question"], ws, "reread")
            assert o["text"] in out["receipt"]["answer"]["text"] and out["receipt"]["scope"] == "sandbox"
            assert verify(out["envelope"], agent.trust)["verified"]
            ws = await change(agent, ws, c["id"], "official")  # and it can be put back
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
    async with connect(tmp_path) as keeper:
        a = Agent(keeper, brain=RulesBrain(embedder), embedder=embedder)
        out = await a.ask(REFUND, a.workspace())
    a.test_keys = tmp_path
    assert out["receipt"]["agent"]["build"]["commit"] == "a" * 40
    assert verify(out["envelope"], a.trust)["verified"]
    forged = resign(a, out["receipt"], lambda r: r["agent"]["build"].update(commit="b" * 40))
    assert status(verify(forged, a.trust), "release") == "fail"
    monkeypatch.setenv("RAILWAY_GIT_COMMIT_SHA", "not a commit <script>")
    assert release_mod.source_commit() is None


async def test_agent_says_why_it_is_waiting(agent, monkeypatch, caplog):
    monkeypatch.setenv("KEEPER_URL", agent.keeper.url)
    monkeypatch.setenv("KEEPER_TOKEN", "wrong-token-" * 4)
    with pytest.raises(RuntimeError, match="isn't the same in both services"):
        async with connect(wait_s=2):
            pass
    assert "Waiting for the key service" in caplog.text and "KEEPER_TOKEN isn't the same" in caplog.text
    assert "wrong-token" not in caplog.text


# --- a hacked agent: full control of the agent process, and the token it uses to reach the key service ---

async def refused(agent, receipt, change, why):
    r = copy.deepcopy(receipt)
    change(r)
    with pytest.raises(KeeperRefused, match=why):
        await agent.keeper.receipt(r)


async def test_the_agent_holds_no_keys(agent):
    out = await agent.ask(REFUND, agent.workspace())
    pem = b"PRIVATE KEY"
    seen, todo = set(), [agent, agent.keeper]
    while todo:  # walk everything the agent can reach from its own objects
        x = todo.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        assert not isinstance(x, Signer) and not (isinstance(x, bytes) and pem in x)
        if isinstance(x, dict):
            todo += x.values()
        elif isinstance(x, (list, tuple, set)):
            todo += x
        elif type(x).__module__.startswith("proofagent"):
            todo += [v for k, v in vars(x).items() if k != "test_keys"]
    code = "".join((agent_mod.ROOT / "proofagent" / f).read_text() for f in ("agent.py", "web.py", "brains.py", "keeper_client.py"))
    assert "Signer" not in code and "private_key" not in code
    assert verify(out["envelope"], agent.trust)["verified"]


async def test_hacked_agent_cannot_get_a_lie_signed(agent):
    rule = (await agent.ask(REFUND, agent.workspace()))["receipt"]
    live = (await agent.ask("Fare from Boston to Lisbon", agent.workspace()))["receipt"]
    older = (await agent.ask("Fare from Boston to Lisbon", agent.workspace()))["receipt"]

    def fake_rule(r):
        s, a = r["evidence"]["sections"][0], r["answer"]
        s["text"] = s["text"].replace("$90", "$1")
        s["leaf"]["sha256"] = agent_mod.sha256(s["text"])
        for c in a["claims"]:
            c["text"], c["quote"] = c["text"].replace("$90", "$1"), c["quote"].replace("$90", "$1")
        a["text"] = " ".join(c["text"] for c in a["claims"])
        a["sha256"] = agent_mod.sha256(a["text"])

    def fake_price(r):
        env = r["evidence"]["tools"][0]["attestation"]
        st = open_unverified(env)
        st["result"]["fares"][0]["usd"] = 1
        env["payload"] = base64.b64encode(canon(st)).decode()

    def fake_answer(r):
        r["answer"]["text"] = "Refunds are free for everyone."
        r["answer"]["sha256"] = agent_mod.sha256(r["answer"]["text"])

    def weaker_policy(r):
        r["policy"]["body"]["retrieval"]["min_cosine"] = 0.0
        r["policy"]["sha256"] = agent_mod.sha256(canon(r["policy"]["body"]))

    def better_score(r):
        r["evidence"]["sections"][0]["score"] = 0.99
        r["searches"][0]["results"][0]["score"] = 0.99

    await refused(agent, rule, fake_rule, "not in the signed corpus")
    await refused(agent, live, fake_price, "does not match its contents")
    await refused(agent, live, lambda r: r["evidence"].update(tools=older["evidence"]["tools"]), "different answer")
    await refused(agent, rule, fake_answer, "not made of its claims")
    await refused(agent, rule, weaker_policy, "policy is not the approved one")
    await refused(agent, rule, better_score, "does not reproduce")
    await refused(agent, rule, lambda r: r["agent"]["build"].update(sha256="0" * 64), "build is not the approved one")
    await refused(agent, rule, lambda r: r.update(issued_at="2026-01-01T00:00:00+00:00"), "time is not now")
    await refused(agent, rule, lambda r: r["signer"].update(version="9"), "key service")
    await refused(agent, rule, lambda r: r.clear(), "Not signed")
    await agent.keeper.receipt(rule)  # and the honest one is signed


async def test_hacked_agent_cannot_hide_an_outdated_rule(agent):
    ws = await change(agent, agent.workspace(index_lag_s=60))
    stale = (await agent.ask(REFUND, ws, "serve"))["receipt"]

    def hide(r):
        r["corpus"]["behind"] = []
        next(d for d in r["policy"]["decisions"] if d["rule"] == "index_current").update({"pass": True})
    await refused(agent, stale, hide, "misreports")


async def test_old_official_rulebook_is_refused(agent, embedder):
    """Even one that was genuinely signed: it is no longer current."""
    old = agent.corpus.editions()[-2]["snapshot"]
    receipt = (await agent.ask("Do you fly to Mars?", agent.workspace()))["receipt"]
    env = Signer.load("corpus", agent.test_keys).sign("snapshot", old.statement())
    await refused(agent, receipt, lambda r: r["corpus"].update(index=env, head=env), "no longer current")


async def test_key_service_takes_ids_not_words(agent):
    for applied in (["classic-refund/free"], ["Refunds are free."], ["classic-refund/45"] * 2, ["../../etc/passwd"]):
        with pytest.raises(KeeperUnavailable, match="400"):
            await agent.keeper.rulebook(applied)
    with pytest.raises(KeeperRefused):  # more changes than one visit allows
        await agent.keeper.rulebook(["classic-refund/45", "classic-refund/official"] * 5)
    st = open_unverified(await agent.keeper.rulebook(["classic-refund/45"]))
    assert st["scope"] == "sandbox" and st["based_on"] == agent.corpus.active().root


async def test_key_service_needs_the_token(agent):
    for token in ("", "wrong" * 10):
        stranger = KeeperClient(agent.keeper.url, token)
        for ask in (stranger.identity(), stranger.rulebook([]), stranger.live("get_fares", {"origin": "BOS", "destination": "LIS", "request_id": "x"})):
            with pytest.raises(KeeperUnavailable):
                await ask
        await stranger.close()


async def test_no_key_service_means_no_answer(agent, embedder):
    from proofagent.brains import RulesBrain
    gone = Agent(KeeperClient("http://127.0.0.1:9", "x" * 40), brain=RulesBrain(embedder), embedder=embedder)
    with pytest.raises(KeeperUnavailable):
        await gone.ask(REFUND, gone.workspace())


def test_retired_keys_only_count_for_old_receipts():
    old = json.loads((Path(__file__).parent / "receipt_v1.json").read_text())
    for retired_at, ok in (("2099-01-01T00:00:00+00:00", True), ("2020-01-01T00:00:00+00:00", False)):
        trust = copy.deepcopy(old["trust"])
        for k in trust["keys"].values():
            k["retired_at"] = retired_at
        res = verify(old["envelope"], trust)
        assert res["verified"] == ok and status(res, "keys") == ("note" if ok else "fail")


def test_browsers_recheck_every_file_after_a_deploy():
    from fastapi.testclient import TestClient
    from proofagent.web import app
    site = TestClient(app)   # not started, so this needs no key service
    for path in ("/", "/static/app.css", "/static/app.js", "/static/lineage.js", "/static/verify.js"):
        first = site.get(path)
        assert first.status_code == 200 and first.headers["cache-control"] == "no-cache", path
        if path.startswith("/static/"):   # unchanged files cost one short "still current" reply, not a download
            assert site.get(path, headers={"if-none-match": first.headers["etag"]}).status_code == 304, path
