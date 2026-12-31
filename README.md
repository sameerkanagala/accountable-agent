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
2. Under "Simulate a rule change", pick Classic refund fee, change it to $45 and publish. That is v3 in your private copy.
3. Ask again within 20 seconds. Search still reads v2, so the answer depends on the policy you pick:
   - **Hold the answer** withholds it and says why.
   - **Re-read first** updates the index, then answers $45.
   - **Answer anyway** says $90, and the receipt itself proves it was outdated.
4. Press "Try to alter it" and change a figure. The proof breaks.

## Lineage

Every answer shows a graph of what led to it, with six kinds of box, each with its own colour and icon: document, data, code, policy, decision and result. Boxes show only a title. Select one to see its details and hash, and to open the document behind it. Select a kind in the legend to pick it out.

The build and the policy are separate, and each has its own hash. They meet at the release, which signs both hashes in one list:

```
Git commit -> agent build --+
                            +--> release approved --> decisions --> answer --> receipt
freshness policy -----------+
```

The three decision boxes (Relevant? Up to date? Has evidence?) are the policy's checks grouped into plain questions, with the results recorded in the signed receipt.

The rulebook, each policy document (any version) and the freshness policy open as pages you can print or save as PDF, with the quoted passage highlighted. The page hashes the document text again each time and says whether it matches.

## The freshness policy

Publishing a rule takes effect at once, but search needs time to index it. The policy says what the agent does in between, and how old live data may be.

| Source | Rule |
|---|---|
| Rulebook, **Hold the answer** | If a rule the answer relies on has a newer version search can't see yet, don't answer |
| Rulebook, **Re-read first** | Index the new version first, then answer from it |
| Rulebook, **Answer anyway** | Answer from the older version and mark the receipt as outdated |
| Live data, every option | Must be read at most 30 seconds before the answer, or it isn't used |

"Followed" means the verifier compared these limits again with the signed evidence: which version search had, which was published, and when each live result was read.

## Versions and hashes

- **Rulebook**: all documents together, as one numbered version with one hash. It goes up by one each time a document version takes effect. A simulated change shows as "v5, your change 1".
- **Document and section**: each has its own hash, shown in the page and recomputed there from the text.
- **Everything else**: build, policy, answerer, redactor, embedding model and live data server each have a version and hash, checked against the signed release.

## What a receipt holds

| Part | How it is proved |
|---|---|
| Answer | Each claim cites one source. Policy claims carry an exact quote; every figure must appear in its source |
| Rulebook version and section | Section text, hash and Merkle path to a snapshot signed by the **corpus** key |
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
python verify.py receipt.json --trust trust.json --rulebook rulebook-v5.json
```

Get `trust.json` (public keys) through a channel you trust, not from whoever handed you the receipt.

## Changing things

- **Prepared changes**: edit `proofagent/changes.json`. Each one swaps a single sentence, and the `official` text must match the rulebook word for word. If that rule later changes, the option disappears instead of breaking.
- **Corpus**: add `corpus/<doc>/v<N>.md` with an `effective_from` date. Released document and rulebook versions are locked: editing one, removing one or backdating a new one stops the agent from starting. Commit the updated `corpus.lock.json` that `setup` writes.
- **Policy, code, redactor, embedding model**: until you run `setup` again to approve the change, new receipts fail "Build and policy were approved". The Claude model name is recorded in each receipt but is not part of the approval.
- **Live data**: replace the SQLite functions in `fares_server.py`. Keep `attest()`.

Tests: `pip install -r requirements-dev.txt && python -m pytest`

## Pipeline

Changes go through a pull request. `.github/workflows/ci.yml` runs on every PR and again on `main`:

| Job | What it does |
|---|---|
| Tests | Runs the test suite and checks that every document version is locked |
| Container, SBOM and scan | Builds the Dockerfile, starts it, asks questions and verifies the receipts from outside. Writes SPDX and CycloneDX SBOMs, kept 90 days as build artifacts. Fails on critical vulnerabilities that have a fix |
| Percy | Photographs 14 screens on desktop and phone. Hashes, prices, times and versions are masked, so a difference means the design changed |

`check-live.yml` runs after Railway deploys: it confirms the live site is running the new commit and that its receipts verify. You can also start it by hand from the Actions tab. Set the repository variable `SITE_URL` to your site's address to turn it on; without it the check is skipped.

Percy needs a repository secret called `PERCY_TOKEN`. Without it, in a fork for example, the job still opens every screen and passes, but uploads nothing. No workflow needs editing. Turn on "Wait for CI" in Railway so a failed run on `main` never deploys.

Not here yet: the release is still signed by the server at start-up, not by this pipeline. The SBOM describes the image built in CI; Railway builds its own from the same commit.

## Putting the demo on the public internet

Visitors can't write rules. They pick from the prepared changes in `proofagent/changes.json`, and the server accepts only a change's id, never text. Their changes stay in memory: at most 8 each, 5 versions per document, 300 visitors, gone after 20 idle minutes. Any snapshot with a simulated change is signed by a separate **sandbox** key, so it can never verify as official.

- Run one process, behind HTTPS with a request-size limit. The browser check needs HTTPS or localhost.
- Keep `keys/` in a persistent secret store, or old receipts stop verifying after a redeploy.
- The Dockerfile runs `setup` at every start, so each deploy approves itself. That suits a demo; in production, sign releases in CI.
- On Railway: attach a volume at `/keys`, set `RAILWAY_RUN_UID=0` so the app can write to it, and set `PORT=8000` to match the domain's target port.
- With Claude enabled, set a spend limit. The built-in limits are 12 questions a minute per visitor and 240 overall.

Settings: `INDEX_LAG_S`, `SESSION_IDLE_S`, `MAX_SESSIONS`, `ASKS_PER_MIN`, `GLOBAL_ASKS_PER_MIN`, `SECURE_COOKIE`, `PROOFAGENT_KEYS`. The Git commit comes from `RAILWAY_GIT_COMMIT_SHA`, or `SOURCE_COMMIT` on other hosts. If the repository is public, set `SOURCE_URL` to its GitHub address and the graph links to the commit.

## What a receipt does not prove

- **That the answer is right.** It proves which sources and rules produced it. The gates check quotes and figures, not whether a paraphrase is fair or the best section was picked.
- **What code really ran.** The build hash is self-reported. Proving it takes a signed CI build and remote attestation from the host.
- **When it was signed.** Time comes from the server clock. A trusted timestamp or public transparency log would fix that, and would also expose a whole history being rewritten or its latest receipts being dropped.
- **Key safety.** All five keys sit in one folder here. In production each belongs to its own service, in a KMS or HSM.

The PII redactor matches patterns, so it misses anything without a fixed shape, such as a name mentioned in passing. The page lists what the running version catches and misses, by running it on each example. The bundled embedding model is small; the 0.40 cosine limit was set by hand on about 20 questions.
