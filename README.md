# Accountable Agent

**An AI agent that backs up every answer: which rule, which version, which policy, which build. And when it can't, it says so.**

Everyone is building agents. Very few can show why you should believe the answer. This is a small, complete example of one that can.

**[Try the live demo](https://accountable-agent-production.up.railway.app)**. No sign-up. It's a help assistant for a fictional airline.

<img src="docs/lineage.png" width="560" alt="An answer the agent refused to give because its search index was out of date, with a graph showing everything that led to that decision">

*Here a rule changed seconds ago and search hasn't caught up. The agent notices, holds the answer, and shows why.*

## See it in two minutes

1. Ask **"Can I get a refund on a Classic fare?"** It says $90 and cites Fare rules v2.
2. Look at the graph below the answer. Click any box to see its version and hash, and open the document behind it.
3. Under **Simulate a rule change**, change that fee to $45 and publish.
4. Ask again within 20 seconds. The rule has changed but search still has the old one, so the agent **holds the answer** instead of quoting an outdated price.
5. Click **Try to alter it** and change a number. The proof breaks.

## What makes it accountable

- **It cites exactly.** Every statement about a rule carries a word-for-word quote. Every figure must appear in its source.
- **It knows when it's out of date.** It compares what search can see with what has been published, and follows a policy you choose: hold the answer, re-read first, or answer anyway and mark it outdated.
- **It refuses with evidence too.** "I can't answer that" comes with the same proof as an answer.
- **It can be checked without trusting it.** Each answer has a signed receipt. Your browser verifies it, or you can use one small script with no access to the agent.
- **The agent can't vouch for itself.** It holds no keys. A separate key service looks up prices and builds the rulebook itself, checks every answer with an independent verifier, and only then signs it.

## How it works

```mermaid
flowchart LR
  Q[Question] --> R[PII redactor] --> S[Search]
  B[(Signed rulebook)] --> S
  R --> L[Live data over MCP]
  S --> C{Relevant?<br>Up to date?<br>Has evidence?}
  L --> C
  G[Git commit] --> A[Agent build] --> V{Release<br>approved}
  P[Policy] --> V
  V --> C
  C --> N[Answer, or a refusal] --> K{Key service<br>checks again} --> T[Signed receipt]
```

It works offline with no AI model: a small rules engine finds and quotes the right rule. Give it an API key and Claude does the looking up and writing instead, through exactly the same checks. The model is never trusted: it proposes statements, and the checks decide what gets out.

[How it works](docs/how-it-works.md) covers what a receipt holds, how each part is proved, and the freshness policy in full.

## Run it

You need Python 3.13.

```
git clone https://github.com/sameerkanagala/accountable-agent.git
cd accountable-agent
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m proofagent.cli serve      # http://127.0.0.1:8000
```

That starts the agent and, beside it, its key service. The first run creates the keys.

To use Claude, set `ANTHROPIC_API_KEY` before `serve`. That path is only tested with a stand-in model so far, so treat it as experimental.

To put your own copy online, see [Deploying](docs/deploying.md).

## Check a receipt yourself

Download a receipt from the demo, then:

```
pip install cryptography
curl -o trust.json https://accountable-agent-production.up.railway.app/.well-known/proof-agent-trust.json
python proofagent/verify.py receipt.json --trust trust.json
```

`verify.py` uses nothing else from this project, so you can read all of it before you rely on it. For anything that matters, get the public keys from somewhere other than the site you're checking.

## Make it yours

| To change | Edit |
|---|---|
| The documents | `corpus/<document>/v<N>.md`. Add a new version; released ones are locked |
| The policy | `policies/*.json` |
| The live data | `proofagent/fares_server.py`. Keep its `attest()` function |
| The rule changes visitors can simulate | `proofagent/changes.json` |
| What counts as personal data | `proofagent/redact.py` |

After changing the documents, run `python -m proofagent.cli setup` and commit `corpus.lock.json`. For everything else, just restart.

## What it doesn't prove

- **That an answer is right.** It proves where the answer came from. The checks cover quotes, figures and freshness, not whether the best rule was picked or a summary is fair.
- **What code really ran.** The agent reports its own build. The key service approves only the code it has itself, but both are deployed from the same place. Signing releases in CI is the next step.
- **That whoever runs it is honest.** Separate services stop a hacked agent. They don't stop an owner who controls both.
- **Exactly when it was signed.** The time comes from the server's own clock.
- **That all personal data was removed.** The redactor matches patterns. The demo lists what it catches and what it misses.

It's a demonstration, not a product. The search model is small, and its cut-off was set by hand on about 20 questions.

## Related work

Others are working on neighbouring problems: [Agent Receipts](https://github.com/agent-receipts/ar) signs what agents *do*, and [answerproof](https://github.com/royalpinto007/answerproof) is a library that signs receipts for RAG answers. This project is a working example you can click through, with a focus on out-of-date sources and on refusing to answer.

## Contributing

Issues and pull requests are welcome. Run `pip install -r requirements-dev.txt && python -m pytest` first. CI also builds the container, writes an SBOM, scans it, and compares screenshots with Percy. None of it needs secrets in a fork. If you change what a receipt says, add a test that tries to forge it.

The project was first called proof-agent. The Python package is still `proofagent` because that name is part of what gets signed, and changing it would stop older receipts verifying.

## Licence

[MIT](LICENSE)
