# Apify Store Launch & Unit Economics Report (Batch 1 — 3 B2B + MCP Actors)

> **Status**: Launch-Ready (Local Verified — 0 Errors across Offline Tests, Live Public API Smoke Tests, and All 3 Docker Builds)  
> **Branch**: `apify-factory-mvp`  
> **Verification Date**: 2026-12-06  
> **Compliance**: 100% official public APIs (`data.sec.gov`, `crt.sh` / CertSpotter public CT, `rdap.org`, `api.github.com`). Zero CAPTCHA bypass, zero anti-bot evasion, zero login scraping.

---

## 1. Executive Summary & Verification Matrix

All 3 vertical B2B + MCP Actors conform to the **Apify Actor Specification v1**, **Pay-Per-Event (PPE)** monetization standard, and **Model Context Protocol (MCP)** tool schema specification.

| Actor | Offline Deterministic Tests | Live Public API Smoke | Live Records & Latency | Docker Build (`node:20-alpine` + `apify` v3) | Runtime SDK Check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`sec-edgar-filings-mcp`** | PASS (5 unit + schema suites) | **PASS** (`AAPL` via `data.sec.gov`) | 6 records (5 filings, 3 Form 4 XML txs, 1 XBRL KPI summary) in `4.78s` | **PASS** (`320MB`) | `Actor.charge`: `function` |
| **`ssl-ct-subdomain-recon-mcp`** | PASS (4 unit + fallback suites) | **PASS** (`iana.org` via `crt.sh` + `rdap.org`) | 9 records (1 domain summary + 8 subdomains, 6 expiry alerts) in `5.69s` | **PASS** (`320MB`) | `Actor.charge`: `function` |
| **`github-bounty-oss-intel-mcp`** | PASS (6 unit + rate-limit suites) | **PASS** (`apify/crawlee` via `api.github.com`) | 11 records (1 repo health + 5 pain points + 5 releases) in `2.41s` | **PASS** (`320MB`) | `Actor.charge`: `function` |

- **Total Offline Test Suite (`npm run verify`)**: **19 / 19 PASS** in `~91ms` (zero network dependency).
- **Container Live Run Test**: `docker run --rm -e APIFY_INPUT='...' apify-factory-github-bounty-oss-intel-mcp:smoke` exited `0`, returned live release data, and verified PPE billing (`$0.034`).

---

## 2. Live Public API Smoke Sample Highlights

### 2.1 `sec-edgar-filings-mcp` (`AAPL`)
- **Official Endpoints Hit**: `www.sec.gov/files/company_tickers.json`, `data.sec.gov/submissions/CIK0000320193.json`, `data.sec.gov/api/xbrl/companyfacts/CIK0000320193.json`, and raw SEC Form 4 XML files (XSL prefix stripped automatically).
- **Live Sample Extracted**:
  - `Apple Inc. (CIK 0000320193)` — Industry: Electronic Computers, Exchange: Nasdaq.
  - **FY2026 Revenue**: `$478.83B` (`+15.06% YoY`, `10-K`).
  - **FY2026 Operating Income**: `$158.06B` (`+18.80% YoY`, `10-K`).
  - **Form 4 Insider Trades Parsed**: `3` structured XML transactions.
  - **MCP Markdown Bundle**: `2,031` characters written to `MCP_BUNDLE.md`.
  - **Simulated PPE Revenue**: `$0.0500` for this small 1-ticker run.

### 2.2 `ssl-ct-subdomain-recon-mcp` (`iana.org`)
- **Official Endpoints Hit**: `crt.sh/?q=%.iana.org&output=json` (primary succeeded; CertSpotter fallback verified in offline tests) + `rdap.org/domain/iana.org`.
- **Live Sample Extracted**:
  - **CT Asset Summary**: `27` unique hostnames (`2` active, `6` expiring within 30 days, `19` expired filtered out, `2` wildcards).
  - **RDAP Posture**: Registrar `CSC Corporate Domains, Inc.`, DNSSEC Signed `Yes`, `367` days until domain expiry, `4` authoritative nameservers.
  - **MCP Markdown Bundle**: `2,440` characters written to `MCP_BUNDLE.md`.
  - **Simulated PPE Revenue**: `$0.0390` for this 1-domain run.

### 2.3 `github-bounty-oss-intel-mcp` (`apify/crawlee`)
- **Official Endpoints Hit**: `api.github.com/repos/apify/crawlee`, `/releases`, `/issues`, `/search/issues` (unauthenticated compliant access).
- **Live Sample Extracted**:
  - **Health Score**: `100 / 100` (Grade `A`) — `26,682` stars, `1,800` forks, `113` open issues, `Apache-2.0`, pushed `0d` ago.
  - **Extracted**: `5` top pain-point issues ranked by composite `painScore` + `5` recent releases.
  - **Rate-Limit Telemetry**: Cleanly surfaced (`remaining: 9 / 10` on search, `55 / 60` on core REST in container run).
  - **MCP Markdown Bundle**: `2,272` characters written to `MCP_BUNDLE.md`.
  - **Simulated PPE Revenue**: `$0.0500` for this 1-repo run.

---

## 3. Pay-Per-Event (PPE) Pricing & Gross Margin Unit Economics

### Assumptions (Apify Store PPE Economics)
- **Apify Platform Commission**: `20%` of gross PPE revenue (`Apify Creator payout = 80% * Gross Revenue - Platform Compute Cost`).
- **Actor Compute Footprint**: Pure Node.js 20 Alpine HTTP/JSON/XML processing (no headless browser!). Runs comfortably in **256 MB RAM** (`0.25 GB`).
- **Apify Compute Unit (CU) Cost**: `1 CU = 1 GB-hour` (~`$0.30/CU` platform baseline on standard tiers).
  - A `6-second` run at `256 MB` consumes `0.25 * (6 / 3600) = 0.000417 CU` ≈ **`$0.000125`** compute cost!
  - Even a heavy `30-second` run at `512 MB` consumes `0.5 * (30 / 3600) = 0.00417 CU` ≈ **`$0.00125`** compute cost.

### Per-Run Economics Breakdown

| Actor | Typical B2B Run Workload | Gross PPE Charge | Apify 20% Fee | Est. Compute Cost (256MB) | Net Creator Profit / Run | Net Margin |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`sec-edgar-filings-mcp`** | 2 tickers, 10 filings each, 2 XBRL summaries + MCP brief | `$0.1250` | `$0.0250` | `$0.0003` | **`$0.0997`** | **79.8%** |
| **`ssl-ct-subdomain-recon-mcp`** | 3 root domains, 120 unique subdomains + RDAP + MCP brief | `$0.1350` | `$0.0270` | `$0.0004` | **`$0.1076`** | **79.7%** |
| **`github-bounty-oss-intel-mcp`** | 3 repos, 60 intel items (bounties/pain points/releases) + MCP brief | `$0.1800` | `$0.0360` | `$0.0003` | **`$0.1437`** | **79.8%** |

### Monthly Revenue Sensitivity (All 3 Actors Combined)

| Adoption Stage | Monthly Runs / Actor | Avg Gross / Run | Monthly Gross Revenue | Monthly Net Payout (after 20% + CU) |
| :--- | ---: | ---: | ---: | ---: |
| Early Traction (Organic + MCP Directory) | `1,000` | `$0.147` | `$440` | **`~$351 / mo`** |
| Growing B2B Scheduled Workflows | `5,000` | `$0.147` | `$2,200` | **`~$1,754 / mo`** |
| Scale (AI Agent / MCP High-Volume Tier) | `25,000` | `$0.147` | `$11,000` | **`~$8,770 / mo`** |

> **Why Margins Approach the Theoretical 80% Ceiling**: Because none of these 3 Actors require Chromium/Playwright or residential proxies, compute cost is `< 0.5%` of gross PPE revenue. Nearly the entire `80%` creator share converts directly to net profit.

---

## 4. 5-Minute One-Click Launch Checklist (`apify push` + PPE Activation)

Once you have your Apify account and personal API token (`APIFY_TOKEN`) ready, run the following exact commands to publish all 3 Actors to Apify Store:

### Step 1: Install Apify CLI & Authenticate (~30 seconds)
```bash
npm install -g apify-cli
apify login --token "$APIFY_TOKEN"
apify info
```

### Step 2: Run Local Pre-Flight QA Gate (~10 seconds)
```bash
npm run verify
```
Confirm all `19/19` offline deterministic tests and manifest checks report `PASS`.

### Step 3: Push All 3 Actors to Apify Cloud (~3 minutes)
Each Actor directory is 100% self-contained (`Dockerfile`, `.actor/`, `src/runtime.js`, `package.json`):

```bash
# 1. SEC EDGAR Filings & XBRL MCP
(cd actors/sec-edgar-filings-mcp && apify push)

# 2. SSL CT Subdomain & RDAP Recon MCP
(cd actors/ssl-ct-subdomain-recon-mcp && apify push)

# 3. GitHub Bounties, Pain Points & Release Intel MCP
(cd actors/github-bounty-oss-intel-mcp && apify push)
```

### Step 4: Configure Pay-Per-Event (PPE) Monetization in Apify Console (~1 minute)
For each Actor in **Apify Console -> Actors -> `<actor-name>` -> Publication -> Monetization**:
1. Select **Pay per event (PPE)**.
2. Copy the exact event names and USD prices from each Actor's `.actor/pay_per_event.json`:
   - **`sec-edgar-filings-mcp`**: `actor-start` (`$0.005`), `filing-extracted` (`$0.004`), `xbrl-facts-extracted` (`$0.015`), `mcp-bundle-generated` (`$0.010`).
   - **`ssl-ct-subdomain-recon-mcp`**: `actor-start` (`$0.005`), `domain-recon-completed` (`$0.020`), `subdomain-discovered` (`$0.0005`), `mcp-bundle-generated` (`$0.010`).
   - **`github-bounty-oss-intel-mcp`**: `actor-start` (`$0.005`), `repo-analyzed` (`$0.015`), `intel-item-extracted` (`$0.002`), `mcp-bundle-generated` (`$0.010`).
3. Set **Default Memory** to `256 MB` (or `512 MB` max) in **Settings** to maximize net margin.
4. Run **1 test run** on Apify Cloud per Actor with default prefilled input and verify:
   - `DATASET` items appear in the **Filings / Subdomains / OSS Intelligence** table view;
   - `MCP_BUNDLE.md` and `PPE_LEDGER.json` appear in Key-Value Store;
   - Real `Actor.charge()` events register in the Run Billing tab.
5. Toggle **Public** and publish to **Apify Store** (categories: *Finance / Business* for SEC EDGAR, *Developer Tools / Cybersecurity* for SSL CT Recon, *Developer Tools / Open Source* for GitHub Bounty Intel).

### Step 5: Verify Hosted MCP Endpoint (~30 seconds)
Once published, every Actor is immediately callable via Apify's official MCP Server URL:
```text
https://mcp.apify.com/?actors=<your-username>/sec-edgar-filings-mcp,<your-username>/ssl-ct-subdomain-recon-mcp,<your-username>/github-bounty-oss-intel-mcp
```
Update `<your-apify-username>` in each Actor's `README.md` and `mcp_tool_schema.json` once your Apify username is finalized.

---

## 5. Operational Notes & Known Edge Cases
- **Docker Base Image Registry Mirror**: Standard `Dockerfile` uses `FROM node:20-alpine`, which builds natively on Apify Cloud. In environments where `registry-1.docker.io` times out locally, pre-pull `public.ecr.aws/docker/library/node:20-alpine` and tag it as `node:20-alpine`.
- **SEC EDGAR Rate Limits**: Strictly enforced at `<= 7.5 req/s` with automatic `429/5xx` exponential backoff and compliant `User-Agent`.
- **`crt.sh` Transient Load Spikes**: Automatically retries twice and falls back to CertSpotter's public CT API (`certspotter_fallback`) so Actor runs remain resilient.
- **GitHub API Unauthenticated Tier**: Unauthenticated runs share GitHub's `60 req/hr` core and `10 req/min` search limits. The Actor reads `x-ratelimit-*` headers and degrades gracefully if exhausted; passing `githubToken` unlocks `5,000 req/hr`.

---

## 6. Native USDC On-Chain Settlement via x402 Gateway (`src/x402_gateway/`)

> **Why Dual-Track (x402 USDC Primary + Apify Store Optional)?**  
> Apify Store creator payouts settle in fiat (requiring an overseas bank account or international wire transfer) and charge a `20%` platform fee. Our built-in **`src/x402_gateway/`** module reuses the exact same 3 Actors' `src/core.js` engines behind a standard **HTTP `402 Payment Required` (x402 v1 & v2)** middleware so every API & MCP call settles **directly in native USDC on Base (`eip155:8453`) straight into your self-custody wallet** — zero overseas credit card, zero wire transfer, **$0/mo hosting on Render Free Tier**, **1,000 free mainnet settlements/month on Coinbase CDP Facilitator**, and **~100% gross margin** during early traction.

### 6.1 Exposed x402 REST & MCP Endpoints

| Endpoint / Method | Reused Actor Engine | Price (USDC) | Atomic Units (6 dec) | Protocol Support |
| :--- | :--- | ---: | ---: | :--- |
| `POST /api/sec-edgar` (also `GET`) | `actors/sec-edgar-filings-mcp/src/core.js` | `$0.05` | `50000` | x402 v1 (`X-PAYMENT`) & v2 (`PAYMENT-SIGNATURE`) |
| `POST /api/ssl-recon` (also `GET`) | `actors/ssl-ct-subdomain-recon-mcp/src/core.js` | `$0.03` | `30000` | x402 v1 & v2 |
| `POST /api/github-intel` (also `GET`) | `actors/github-bounty-oss-intel-mcp/src/core.js` | `$0.04` | `40000` | x402 v1 & v2 |
| `POST /mcp` (`tools/list` free, `tools/call` paid) | All 3 MCP tools (`sec_edgar_filings_mcp`, `ssl_ct_subdomain_recon_mcp`, `github_bounty_oss_intel_mcp`) | `$0.03–$0.05` | `30000–50000` | MCP JSON-RPC 2.0 + x402 |
| `GET /.well-known/x402.json` | Discovery Manifest | **Free** | `0` | Coinbase x402 Bazaar & `payapi.market` |
| `GET /health` | Liveness, Network & Auth Mode Telemetry (`facilitatorAuthMode`, `network`, zero secret leakage) | **Free** | `0` | Render / Fly.io health check |

### 6.2 Supported USDC Settlement Networks & Facilitator Auth Modes

| `X402_NETWORK` Value | Network | Official USDC Contract / Mint | Recommended Facilitator |
| :--- | :--- | :--- | :--- |
| `eip155:8453` (or `base`, **production default**) | Base Mainnet | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | **Coinbase CDP Facilitator** (`https://api.cdp.coinbase.com/platform/v2/x402`, JWT Bearer Auth) |
| `eip155:84532` (or `base-sepolia`) | Base Sepolia Testnet | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | Public testnet facilitator (`https://x402.org/facilitator`, unauthenticated) |
| `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` (or `solana`) | Solana Mainnet | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | Coinbase CDP Facilitator or custom Solana x402 facilitator |

- **Zero-Dependency CDP JWT Auth (`src/x402_gateway/cdp_auth.js`)**: When both `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` are set, the gateway automatically signs per-request `Authorization: Bearer <jwt>` tokens (supporting both **Ed25519 64-byte base64** and **ECDSA ES256 PEM** keys using pure Node.js `node:crypto`) bound to each exact `/verify` and `/settle` URI, and reports `facilitatorAuthMode: "cdp_jwt"` on `GET /health` (never exposing keys). When omitted, it falls back cleanly to `facilitatorAuthMode: "unauthenticated"` for testnet/third-party facilitators.

### 6.3 Recommended Primary Deployment: Render Free Tier (Zero Credit Card, $0/mo) + Coinbase CDP (1,000 Free Mainnet Settlements/mo)

> **Why Render + Coinbase CDP First?**
> - **Render Free Tier**: Supports custom `Dockerfile.x402`, automatic HTTPS (`*.onrender.com`), 512MB RAM, and **requires NO overseas credit card** (`$0/mo`).
> - **Coinbase CDP Facilitator**: Public `x402.org/facilitator` is testnet-only; **Coinbase CDP (`https://api.cdp.coinbase.com/platform/v2/x402`)** is required for **Base Mainnet real USDC settlement + automatic Coinbase x402 Bazaar indexing**, and includes **1,000 free mainnet settlements per month** with a free CDP API Key.

#### Step 1: Create Your Free Coinbase CDP API Key (~2 minutes, No Credit Card)
1. Sign up / log in at **[Coinbase Developer Platform (portal.cdp.coinbase.com)](https://portal.cdp.coinbase.com/)** (free developer account; first **1,000 Base Mainnet x402 settlements/month are free**).
2. Navigate to **API Keys -> Secret API Keys -> Create API Key**.
3. Choose **Ed25519** (recommended: single-line base64 secret, easiest to paste into Render) or **ECDSA (ES256 PEM)** — `src/x402_gateway/cdp_auth.js` supports both automatically.
4. Save two values safely:
   - **`CDP_API_KEY_ID`** (format: `organizations/<org-id>/apiKeys/<key-id>`)
   - **`CDP_API_KEY_SECRET`** (base64 Ed25519 string or PEM EC private key)

#### Step 2: 1-Click Deploy via Root `render.yaml` Blueprint (~2 minutes, Zero Credit Card)
1. Push your repository to GitHub (public or private) and sign in to **[Render](https://dashboard.render.com/)** with GitHub (no credit card required for `plan: free`).
2. Click **New -> Blueprint**, select your repository — Render automatically detects the root **`render.yaml`** configured with:
   - `runtime: docker` & `dockerfilePath: ./Dockerfile.x402` (~135MB zero-dependency `node:20-alpine` image)
   - `plan: free` (`$0/mo`, automatic HTTPS)
   - `healthCheckPath: /health`
   - Pre-configured defaults: `PORT=4020`, `X402_NETWORK=eip155:8453`, `X402_FACILITATOR_URL=https://api.cdp.coinbase.com/platform/v2/x402`
3. In the Render Blueprint prompt, fill in the 4 `sync: false` secrets/variables (never hardcoded in git):
   - **`X402_PAY_TO_ADDRESS`**: Your Base EVM self-custody wallet (`0x...`) that receives USDC directly
   - **`X402_PUBLIC_BASE_URL`**: Your Render URL (e.g., `https://apify-actor-factory-x402.onrender.com` — can be updated right after initial URL assignment)
   - **`CDP_API_KEY_ID`**: Your CDP Key ID from Step 1
   - **`CDP_API_KEY_SECRET`**: Your CDP Key Secret from Step 1 (if using ES256 PEM, single-line `\n`-escaped or multi-line PEM both work)
4. Click **Apply** and wait ~60 seconds for Render to build `Dockerfile.x402` and pass `/health`.
   - *Security Note*: Never set `X402_TEST_BYPASS_TOKEN` in production! Leaving it unset enforces strict Coinbase CDP cryptographic verification (`/verify` + `/settle`) on every paid request.

#### Step 3: One-Command Live Acceptance Verification (`scripts/verify_live_x402.mjs`)
Run the built-in live verifier against your live Render HTTPS URL:
```bash
node scripts/verify_live_x402.mjs --url https://apify-actor-factory-x402.onrender.com --require-cdp-auth
```
This script automatically probes `GET /health`, `GET /.well-known/x402.json`, and all 3 paid endpoints (`POST /api/sec-edgar`, `POST /api/ssl-recon`, `POST /api/github-intel`) to confirm:
- `GET /health` returns HTTP `200`, `network: "eip155:8453"`, `facilitatorAuthMode: "cdp_jwt"`, `payToConfigured: true`, and zero secret leakage;
- `GET /.well-known/x402.json` exposes `bazaarCompatible: true` and all 3 endpoints;
- Every paid endpoint returns genuine HTTP `402 Payment Required` with `PAYMENT-REQUIRED` header, non-placeholder `payTo` wallet, Base Mainnet USDC contract `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, exact atomic USDC pricing (`50000` / `30000` / `40000`), and `extra.bazaar.discoverable === true`.

#### Alternative Cloud Options (Fly.io `fly.toml` / Self-Hosted Docker)
1. **Fly.io (using root `fly.toml`)**:
   ```bash
   fly launch --copy-config --no-deploy
   fly secrets set \
     X402_PAY_TO_ADDRESS="0xYOUR_BASE_USDC_WALLET_ADDRESS" \
     X402_PUBLIC_BASE_URL="https://apify-actor-factory-x402.fly.dev" \
     CDP_API_KEY_ID="organizations/.../apiKeys/..." \
     CDP_API_KEY_SECRET="YOUR_CDP_SECRET"
   fly deploy
   ```
2. **Self-Hosted Docker (`Dockerfile.x402` — Zero npm dependencies)**:
   ```bash
   docker build -f Dockerfile.x402 -t apify-factory-x402:latest .
   docker run -d --name x402-gateway -p 4020:4020 \
     -e X402_PAY_TO_ADDRESS="0xYOUR_BASE_USDC_WALLET_ADDRESS" \
     -e X402_NETWORK="eip155:8453" \
     -e X402_PUBLIC_BASE_URL="https://x402.yourdomain.com" \
     -e X402_FACILITATOR_URL="https://api.cdp.coinbase.com/platform/v2/x402" \
     -e CDP_API_KEY_ID="organizations/.../apiKeys/..." \
     -e CDP_API_KEY_SECRET="YOUR_CDP_SECRET" \
     apify-factory-x402:latest
   ```

### 6.4 Register on Coinbase x402 Bazaar & `payapi.market` (Start Receiving USDC)

1. **Coinbase x402 Bazaar (Automatic Discovery Indexing)**:
   - Because every `402` response sets `extra.bazaar.discoverable = true`, `GET /.well-known/x402.json` publishes the canonical `resources` list + `inputSchema`/`outputSchema`, and the gateway authenticates directly against **Coinbase CDP Facilitator (`https://api.cdp.coinbase.com/platform/v2/x402`)**, Bazaar automatically indexes each endpoint upon its first real settled Base Mainnet transaction!
   - Execute 1 real `$0.03–$0.05` Base USDC self-test call against each of the 3 endpoints using an x402-compatible wallet client (e.g., `@x402/fetch` or Coinbase AgentKit) pointed at `https://apify-actor-factory-x402.onrender.com/api/{sec-edgar,ssl-recon,github-intel}` so Bazaar ingests and lists all 3 resources immediately (covered by CDP's 1,000 free monthly settlements).
2. **`payapi.market` Directory Submission**:
   - Visit `https://payapi.market` -> **Submit API / List x402 Endpoint**.
   - Paste your discovery URL `https://apify-actor-factory-x402.onrender.com/.well-known/x402.json` (or submit the 3 individual endpoints `/api/sec-edgar`, `/api/ssl-recon`, `/api/github-intel`).
   - PayAPI Market auto-probes HTTP `402` headers, validates your `accepts` USDC quote on Base, and displays live pricing (`$0.03` / `$0.04` / `$0.05` USDC) + schema docs to autonomous AI agent buyers.
3. **Direct Settlement Confirmation**:
   - Check incoming USDC transfers directly on BaseScan (`https://basescan.org/address/<X402_PAY_TO_ADDRESS>#tokentxns`). Funds land in your own wallet immediately per call—no withdrawal threshold, no overseas credit card, no fiat bank friction.

