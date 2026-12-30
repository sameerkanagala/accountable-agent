# proof-agent

Question-answering agent where every answer, including a refusal, carries a signed receipt. README.md covers what a receipt proves and what it doesn't.

## Commands

```
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m proofagent.cli setup      # create keys, sign the current build as a release
python -m proofagent.cli serve      # http://127.0.0.1:8000
python -m proofagent.cli ask "Can I bring my dog?"
python -m pytest
```

Built and tested on Python 3.13.

## Layout

- `agent.py`: main path. Redact, look up, propose claims, gate, sign. Start here.
- `brains.py`: `RulesBrain` (offline) and `ClaudeBrain`. Both only propose claims.
- `corpus.py`: versions, signed snapshots, per-visitor `Workspace`. `head` is published, `index` is searchable.
- `fares_server.py`: MCP server. Signs each result.
- `crypto.py`: keys, DSSE envelopes, canonical JSON, Merkle tree.
- `verify.py` and `static/verify.js`: two independent verifiers.
- `web.py`: demo server, sessions and limits.

## Rules that keep the proof honest

- `verify.py` imports only the standard library and `cryptography`. Never import project code into it.
- A change to the receipt format or a gate needs matching changes in `agent.py`, `verify.py` and `static/verify.js`, plus a test that tries to forge it.
- Brains are untrusted. Enforce limits in `Agent._gate`, not in a prompt.
- Redaction runs before embedding, model calls, logging and signing. Never log or store the raw question.
- A snapshot containing visitor text is signed with the sandbox key, never the corpus key.
- Visitor state stays in memory and bounded.
- Never edit a released `corpus/<doc>/vN.md`; add the next version. `corpus.lock.json` enforces this.
- Never commit `keys/` or `receipts/`.

After changing any `proofagent/*.py`, `requirements.txt` or `policies/*.json`, new receipts fail "Build and policy were approved" until `setup` is run again. That is intended. Re-run it once the change is reviewed; don't weaken the check.

## Not done yet

- `ClaudeBrain` has only been tested with a stub, not the real API.
- The Dockerfile has not been built.
- The 0.40 cosine limit was set by hand on about 20 questions; there is no retrieval evaluation set.
- All signing keys live in one folder. Production needs one service per key.
