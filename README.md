# proof-agent

A question-answering agent where every answer, including "I won't answer that", comes with a signed receipt.
The example is a fictional airline: fare rules are a versioned corpus, and live fares and flight status come from a database through an MCP server.

## Run it

```
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m proofagent.cli setup      # creates keys and signs this build as a release
python -m proofagent.cli serve      # http://127.0.0.1:8000
```

It works offline with no model: a small rules engine quotes the corpus. Set `ANTHROPIC_API_KEY` to have Claude choose the lookups and write the answers (`PROOFAGENT_MODEL` picks the model). Both go through the same gates.

## A two-minute demo

1. Ask "Can I get a refund on a Classic fare?" The answer is $90, from Fare rules v2.
2. In the rulebook, open "Refunds after 24 hours", change $90 to $45 and publish. That is v3.
3. Ask again within 20 seconds. Search still reads v2, so the answer depends on the policy you pick:
   - **Hold the answer** withholds it and says why.
   - **Re-read first** updates the index, then answers $45.
   - **Answer anyway** says $90, and the receipt itself proves it was outdated.
4. Press "Try to alter it" and change a figure. The proof breaks.

## What a receipt holds

| Part | How it is proved |
|---|---|
| Answer | Each claim cites one source. Policy claims carry an exact quote; every figure must appear in its source |
| Corpus version and section | Section text, hash and Merkle path to a snapshot signed by the **corpus** key |
| Index freshness | Two signed manifests: what search could see, and what was published |
| Live data | The MCP server's own signature (**fares** key), bound to this receipt's id |
| Policy | Full text and hash: cosine limit, top k, data age, stale-index rule, plus each gate's result |
| Build, redactor, embedding model | Hashes matched to a statement signed by the **release** key |
| Question | Redacted text, plus a salted hash of the original. Only the asker gets the salt |
| Order | Each receipt holds the hash of the one before, so a missing one shows |

The whole thing is signed by the **agent** key. Because the sources have their own keys, a stolen agent key cannot invent a rule or a price.

## Check a receipt yourself

`proofagent/verify.py` imports nothing else from this project. Copy it anywhere:

```
pip install cryptography
python verify.py receipt.json --trust trust.json --question "your exact words"
```

Get `trust.json` (public keys) through a channel you trust, not from whoever handed you the receipt.

## Changing things

- **Corpus**: add `corpus/<doc>/v<N>.md` with an `effective_from` date. Released versions are locked; editing one stops the agent from starting.
- **Policy, code, redactor, embedding model**: until you run `setup` again to approve the change, new receipts fail "Build and policy were approved". The Claude model name is recorded in each receipt but is not part of the approval.
- **Live data**: replace the SQLite functions in `fares_server.py`. Keep `attest()`.

Tests: `pip install -r requirements-dev.txt && python -m pytest`

## Putting the demo on the public internet

Visitors' edits stay in memory: at most 8 edits each, 5 versions per document, 300 visitors, gone after 20 idle minutes. Any snapshot with a visitor's text is signed by a separate **sandbox** key, so it can never verify as official.

- Run one process, behind HTTPS with a request-size limit. The browser check needs HTTPS or localhost.
- Keep `keys/` in a persistent secret store, or old receipts stop verifying after a redeploy.
- With Claude enabled, set a spend limit. The built-in limits are 12 questions a minute per visitor and 240 overall.

Settings: `INDEX_LAG_S`, `SESSION_IDLE_S`, `MAX_SESSIONS`, `ASKS_PER_MIN`, `GLOBAL_ASKS_PER_MIN`, `SECURE_COOKIE`, `PROOFAGENT_KEYS`.

## What a receipt does not prove

- **That the answer is right.** It proves which sources and rules produced it. The gates check quotes and figures, not whether a paraphrase is fair or the best section was picked.
- **What code really ran.** The build hash is self-reported. Proving it takes a signed CI build and remote attestation from the host.
- **When it was signed.** Time comes from the server clock. A trusted timestamp or public transparency log would fix that, and would also expose a whole history being rewritten or its latest receipts being dropped.
- **Key safety.** All five keys sit in one folder here. In production each belongs to its own service, in a KMS or HSM.

The redactor uses patterns, so it misses PII with no fixed shape, such as most names and addresses. The bundled embedding model is small; the 0.40 cosine limit was set by hand on about 20 questions.
