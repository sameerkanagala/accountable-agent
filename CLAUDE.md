# Accountable Agent

The project was first called proof-agent. The Python package stays `proofagent`: the name is in the signed payload types, so renaming it breaks older receipts.

Question-answering agent where every answer, including a refusal, carries a signed receipt. README.md is for newcomers; keep it short. Detail goes in `docs/how-it-works.md` and `docs/deploying.md`. Update them when behaviour changes, and retake `docs/lineage.png` if the graph changes.

## Commands

```
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m proofagent.cli serve      # http://127.0.0.1:8000, and a key service beside it
python -m proofagent.cli keeper     # the key service on its own (needs KEEPER_TOKEN)
python -m proofagent.cli setup      # after changing corpus/: locks the new versions
python -m proofagent.cli ask "Can I bring my dog?"
python -m pytest
```

Built and tested on Python 3.13.

## Layout

- `agent.py`: main path. Redact, look up, propose claims, gate, ask the key service to sign. Start here.
- `keeper.py`: the key service. Holds every private key.
- `keeper_client.py`: how the agent reaches it, or starts one locally.
- `release.py`: hashes of the code, policies and components.
- `brains.py`: `RulesBrain` (offline) and `ClaudeBrain`. Both only propose claims.
- `corpus.py`: versions, signed snapshots, per-visitor `Workspace`. `head` is published, `index` is searchable.
- `fares_server.py`: MCP server, mounted in the key service. Signs each result.
- `crypto.py`: keys, DSSE envelopes, canonical JSON, Merkle tree.
- `verify.py` and `static/verify.js`: two independent verifiers.
- `static/lineage.js`: document pages and the lineage graph, built only from the signed receipt.
- `changes.py`, `changes.json`: prepared rule changes visitors can simulate.
- `static/index.html`: also holds the About and How it works pages, written for visitors, not developers. `route()` in `app.js` switches between them without a reload.
- `web.py`: demo server, sessions and limits.

## Pipeline

- Work on a branch and open a PR. Don't push to `main`: Railway deploys it.
- Actions are pinned to commit SHAs with the version in a comment. Keep it that way.
- `ci/visual.py` must stay repeatable. If a new screen shows something that changes every run, mask it in `MASK`.
- `python ci/check_site.py http://127.0.0.1:8000` checks a running copy from outside.

## Rules that keep the proof honest

- The agent never touches a private key. `Signer` may be used only in `keeper.py`, `fares_server.py` and tests.
- The key service signs only what it built or checked itself. Never add an endpoint that signs what the caller sends. A new one needs a hacked-agent test.
- `verify.py` imports only the standard library and `cryptography`. Never import project code into it.
- A change to the receipt format or a gate needs matching changes in `agent.py`, `verify.py` and `static/verify.js`, plus a test that tries to forge it.
- Brains are untrusted. Enforce limits in `Agent._gate`, not in a prompt.
- Redaction runs before embedding, model calls, logging and signing. Never log or store the raw question.
- A snapshot containing a simulated change is signed with the sandbox key, never the corpus key.
- Visitor state stays in memory and bounded.
- Visitors never supply corpus text. `/api/change` takes ids from `changes.json` only; don't add a text field or bring back an edit route.
- Everything in a receipt has a version and a hash. Bump the `VERSION` constant (or policy `version`) when you change that part.
- Old receipts must keep verifying. For a new receipt format, add a schema version and keep `tests/receipt_v1.json` passing.
- Text in the page that states a limit must be built from the signed policy, not typed in.
- `CATCHES` and `MISSES` in `redact.py` are shown to visitors. Update them with the patterns, and bump `VERSION`.
- Never edit a released `corpus/<doc>/vN.md`; add the next version. `corpus.lock.json` enforces this.
- Never commit `keys/` or `receipts/`.

The key service approves its own copy of the code when it starts, so restart both services together after a change.

## Not done yet

- `ClaudeBrain` has only been tested with a stub, not the real API.
- The 0.40 cosine limit was set by hand on about 20 questions; there is no retrieval evaluation set.
- The release is signed by the key service at start-up. It should be signed in CI.
- One Railway account controls both services.
