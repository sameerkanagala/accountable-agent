# Deploying

The Dockerfile runs anywhere that runs containers. These notes are for Railway, where the demo lives.

## Railway

1. Create a service from your fork. It finds the Dockerfile by itself.
2. Attach a volume at `/keys`. It holds the signing keys. If it's lost, old receipts stop verifying.
3. Set these variables:

   | Variable | Value |
   |---|---|
   | `RAILWAY_RUN_UID` | `0`, so the app can write to the volume |
   | `PORT` | `8000`, and point the domain at the same port |
   | `SOURCE_URL` | Your repository's address, if it's public. The graph then links to the commit |

4. Generate a domain.
5. Turn on **Wait for CI**, so a failed run on `main` never deploys.

## Before you share it

- Run one copy only. Sessions live in its memory.
- Set a spending limit with your host. The built-in limits are 12 questions a minute per visitor session and 240 a minute overall.
- Leave `ANTHROPIC_API_KEY` unset unless you've set a spending limit there too.
- Each deploy clears visitors' simulated changes and causes a short outage.
- Use HTTPS. Browsers only check signatures on HTTPS or localhost.

## For production

This demo cuts two corners. All five signing keys sit in one folder; each should belong to its own service, in a KMS or HSM. And the server approves its own release at start-up; that belongs in CI, with a key the server never holds.

## Settings

| Variable | Default | What it does |
|---|---|---|
| `INDEX_LAG_S` | 20 | How long search trails a published change |
| `SESSION_IDLE_S` | 1200 | When an idle visitor's session is dropped |
| `MAX_SESSIONS` | 300 | Oldest sessions are dropped beyond this |
| `ASKS_PER_MIN`, `GLOBAL_ASKS_PER_MIN` | 12, 240 | Question limits |
| `PROOFAGENT_KEYS` | `keys` (`/keys` in the container) | Where the keys live |
| `PROOFAGENT_MODEL` | `claude-opus-5-6` | Claude model, if an API key is set |
| `SECURE_COOKIE` | 0 (1 in the container) | Send the session cookie over HTTPS only |
| `SOURCE_COMMIT` | none | The Git commit, on hosts other than Railway |

## The pipeline

`ci.yml` runs on every pull request and on `main`:

| Job | What it does |
|---|---|
| Tests | Runs the test suite and checks that every document version is locked |
| Container, SBOM and scan | Builds and starts the container, asks it questions and verifies the receipts from outside. Saves SPDX and CycloneDX SBOMs for 90 days. Fails on critical vulnerabilities that have a fix |
| Percy | Captures 14 screens on desktop and phone. Hashes, prices, times and versions are masked, so a difference means the design changed |

`check-live.yml` runs after each production deploy and checks that the live site is on the new commit and its receipts verify.

Both optional settings live in GitHub, under Settings, Secrets and variables, Actions:

- Secret `PERCY_TOKEN`: from your own Percy web project. Without it, the job still opens every screen but uploads nothing.
- Variable `SITE_URL`: your site's address. Without it, the live check is skipped.

The SBOM describes the image built in CI. Railway builds its own from the same commit.
