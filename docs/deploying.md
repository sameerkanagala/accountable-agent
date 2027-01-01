# Deploying

The Dockerfile runs anywhere that runs containers. These notes are for Railway, where the demo lives.

## Railway

Two services run from the same repository: the agent, which is public, and the key service, which isn't.

**1. The key service**

1. Create a service from your fork, and name it `keeper`.
2. Set its start command to `python -m proofagent.cli keeper`.
3. Attach a volume at `/keys`. It holds the signing keys. If it's lost, old receipts stop verifying.
4. Don't give it a public domain.
5. Set these variables:

   | Variable | Value |
   |---|---|
   | `KEEPER_TOKEN` | A long random value, such as the output of `openssl rand -hex 32` |
   | `PORT` | `8080` |
   | `RAILWAY_RUN_UID` | `0`, so it can write to the volume |

**2. The agent**

1. Create a second service from the same fork. It needs no volume and no start command.
2. Set these variables:

   | Variable | Value |
   |---|---|
   | `KEEPER_URL` | `http://keeper.railway.internal:8080` |
   | `KEEPER_TOKEN` | The same value as the key service |
   | `PORT` | `8080`, and point the domain at the same port |
   | `RAILWAY_HEALTHCHECK_TIMEOUT_SEC` | `600`, so a new agent has time to wait for the key service |
   | `SOURCE_URL` | Your repository's address, if it's public. The graph then links to the commit |

3. Under **Settings**, set the healthcheck path to `/.well-known/proof-agent-trust.json`. It only passes once the key service has approved this version of the agent, so the old agent keeps answering until the new one is ready.
4. Generate a domain.

Turn on **Wait for CI** for both, so a failed run on `main` never deploys. Both redeploy on each push. While the key service restarts, visitors may be asked to try again for a moment.

**If the agent shows 502 and its log stops at "Waiting for application startup"**, it can't use the key service yet. Its log says why:

| Log says | Fix |
|---|---|
| `can't be reached` | `KEEPER_URL` needs `http://`, the key service's private address and its port: `http://keeper.railway.internal:8080` |
| `answered 401` | `KEEPER_TOKEN` isn't the same in both services |
| `answered 404` | The key service is missing its start command |

It gives up after 90 seconds. Railway applies variable changes only when you deploy them.

**If only one service updates after a merge**, check that both are connected to the right repository under **Settings**, **Source**. Renaming the repository on GitHub breaks that link, and each service has to be reconnected.

**To deploy by hand**, press Cmd+K and choose **Deploy latest commit**. **Redeploy** runs the same old commit again.

## Before you share it

- Run one copy of the agent only. Sessions live in its memory.
- Set a spending limit with your host. The built-in limits are 12 questions a minute per visitor session and 240 a minute overall.
- Leave `ANTHROPIC_API_KEY` unset unless you've set a spending limit there too.
- Each deploy ends visitors' sessions, so their simulated changes are cleared.
- Use HTTPS. Browsers only check signatures on HTTPS or localhost.

## For production

One person controls both services here. In production, different teams should own them, the keys should be in a KMS or HSM, and CI should sign the release instead of the key service.

## Settings

| Variable | Default | What it does |
|---|---|---|
| `INDEX_LAG_S` | 20 | How long search trails a published change |
| `SESSION_IDLE_S` | 1200 | When an idle visitor's session is dropped |
| `MAX_SESSIONS` | 300 | Oldest sessions are dropped beyond this |
| `ASKS_PER_MIN`, `GLOBAL_ASKS_PER_MIN` | 12, 240 | Question limits |
| `KEEPER_URL`, `KEEPER_TOKEN` | none | How the agent reaches the key service. Without a URL it starts one beside itself |
| `PROOFAGENT_KEYS` | `keys` (`/keys` in the container) | Where the key service keeps its keys |
| `PROOFAGENT_MODEL` | `claude-opus-5-6` | Claude model, if an API key is set |
| `SECURE_COOKIE` | 0 (1 in the container) | Send the session cookie over HTTPS only |
| `SOURCE_COMMIT` | none | The Git commit, on hosts other than Railway |

## The pipeline

`ci.yml` runs on every pull request and on `main`:

| Job | What it does |
|---|---|
| Tests | Runs the test suite and checks that every document version is locked |
| Container, SBOM and scan | Builds the container and starts both services from it, checks the agent's has no keys, asks it questions and verifies the receipts from outside. Saves SPDX and CycloneDX SBOMs for 90 days. Fails on critical vulnerabilities that have a fix |
| Percy | Captures 18 screens on desktop and phone. Hashes, prices, times and versions are masked, so a difference means the design changed |

`check-live.yml` runs after each production deploy and checks that the live site is on the new commit and its receipts verify. A problem shows as a warning on the run, not a failure, because a failed run would make **Wait for CI** block the next deploy of that commit.

Both optional settings live in GitHub, under Settings, Secrets and variables, Actions:

- Secret `PERCY_TOKEN`: from your own Percy web project. Without it, the job still opens every screen but uploads nothing.
- Variable `SITE_URL`: your site's address. Without it, the live check is skipped.

The SBOM describes the image built in CI. Railway builds its own from the same commit.
