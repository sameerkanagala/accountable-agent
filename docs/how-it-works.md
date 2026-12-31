# How it works

## What happens to a question

1. **Redact.** Personal details are replaced before anything else sees the question.
2. **Look up.** Search finds rules by meaning. Live fares and flight status come from a database through an MCP server, which signs each result.
3. **Propose.** The rules engine, or Claude, proposes statements. Each cites one source.
4. **Check.** The policy decides whether those statements can be released.
5. **Check again, then sign.** The agent sends the whole receipt to the key service. That runs the independent verifier and signs only if every check passes.

## The key service

The agent holds no private keys. They live in a separate service, which never signs what it's told. It signs only what it built or checked itself:

| Key | What the service does before signing | So a hacked agent can't |
|---|---|---|
| **corpus** | Builds the official rulebook from its own copy | Invent a rule |
| **sandbox** | Replays prepared changes by id, from its own copy | Add its own wording |
| **fares** | Looks the fare or flight up itself, as an MCP server | Invent a price |
| **receipt** | Runs the full verifier, recomputes similarity scores, checks the time, and checks the official rulebook is current | Get a false or policy-breaking answer signed |
| **release** | Describes its own copy of the code and policies | Approve itself |

There is no "sign this" request. If the service is down, the agent can't answer, which is the right way to fail.

**What a hacked agent could still do:** refuse to answer, choose a poor rule, or leave out that a visitor had just simulated a change, since only the agent keeps track of visits. It could also show a visitor something with no receipt at all, which is why the page checks every one.

Run locally, both services share your computer, so the separation protects much less. Deploy them separately for the real thing.

## The freshness policy

Publishing a rule takes effect at once, but search needs time to index it. The policy says what the agent does in between, and how old live data may be.

| Source | Rule |
|---|---|
| Rules, **Hold the answer** | If a rule the answer relies on has a newer version search can't see yet, don't answer |
| Rules, **Re-read first** | Index the new version first, then answer from it |
| Rules, **Answer anyway** | Answer from the older version and mark the receipt as outdated |
| Live data, every option | Must be read at most 30 seconds before the answer, or it isn't used |

"Freshness policy was followed" means the verifier compared these limits again with the signed evidence. It doesn't take the agent's word for it.

Indexing really takes milliseconds here. The demo slows it to 20 seconds so you can see the gap.

## What a receipt holds

| Part | How it is proved |
|---|---|
| Answer | Each statement cites one source. Rules carry an exact quote; every figure must appear in its source |
| Rulebook version and section | The section's text, its hash, and a Merkle path to a rulebook signed by the **corpus** key, or **sandbox** if it has a simulated change |
| Whether search was behind | Two signed lists: what search could see, and what was published |
| Live data | The MCP server's own signature (**fares** key), tied to this receipt's id |
| Policy | Its full text and hash, plus the result of each check |
| Build, Git commit, redactor, search model | Matched to a release signed by the **release** key |
| Question | The redacted text, plus a salted hash of the original. Only the asker gets the salt |
| Order | Each receipt holds the hash of the one before, so a missing one shows |

The **receipt** key signs the whole thing. Receipts from before the key service existed were signed with keys the agent held itself. They still verify, with a note, against `retired-keys.json`. Signatures are Ed25519 over [DSSE](https://github.com/secure-systems-lab/dsse) envelopes.

## Versions and hashes

- **Rulebook:** all documents together, as one numbered version with one hash. It goes up by one each time a document version takes effect. A simulated change shows as "v5, your change 1".
- **Documents and sections:** each has its own hash, recalculated in the browser from the text on screen.
- **Released versions never change.** `corpus.lock.json` holds their hashes. Editing one, removing one, or backdating a new one stops the agent from starting.

The build and the policy are separate, each with its own hash. The release is one signed list containing both, so changing either afterwards breaks the check.

## The lineage graph

Six kinds of box: document, data, code, policy, decision and result. It is drawn from the signed receipt. The three decisions are the policy's checks grouped into plain questions:

| Decision | Checks behind it |
|---|---|
| Relevant? | A source was found for every statement, above the similarity limit |
| Up to date? | Rules were current, live data was recent and fetched for this question |
| Has evidence? | Quotes match word for word, and figures appear in their source |

## Simulated changes

Visitors can't write rules. They choose from `proofagent/changes.json`, and the server accepts only a change's id, never text. Each visitor's changes are private, held in memory, and signed with a separate **sandbox** key, so they can never pass as official.

## Adding documents

Create `corpus/<document>/v<N>.md` with an `effective_from` date, run `python -m proofagent.cli setup`, and commit the updated `corpus.lock.json`. A future date is fine: the version waits until then.

In `changes.json`, the `official` wording must match the rulebook word for word. If that rule later changes, the option disappears instead of breaking.

## Checking a downloaded rulebook

```
python proofagent/verify.py receipt.json --trust trust.json --rulebook rulebook-v5.json --question "your exact words"
```

This also confirms that the receipt used that rulebook, and that your question is the one that was asked.
