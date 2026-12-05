# apify-actor-factory

High-demand B2B & MCP-ready **Apify Store Actor Matrix Factory** with standardized **Pay-Per-Event (PPE)** monetization, zero-config local execution, offline deterministic verification, and native **Model Context Protocol (MCP)** schemas.

> 100% legal public data sources only (SEC EDGAR official `data.sec.gov`, public Certificate Transparency / RDAP, GitHub official REST API). Zero CAPTCHA bypassing, zero anti-bot evasion, zero login scraping.

---

## Batch 1 Vertical Actors (`actors/`)

| Actor Directory | Target ICP | Official Public Data Source | PPE Events | MCP Tool Name |
| :--- | :--- | :--- | :--- | :--- |
| [`actors/sec-edgar-filings-mcp`](./actors/sec-edgar-filings-mcp) | AI Equity Research Agents, Quant & Compliance Teams | SEC EDGAR (`data.sec.gov` + Form 4 XML + XBRL `companyfacts`) | `actor-start`, `filing-extracted`, `xbrl-facts-extracted`, `mcp-bundle-generated` | `sec_edgar_filings_mcp` |
| [`actors/ssl-ct-subdomain-recon-mcp`](./actors/ssl-ct-subdomain-recon-mcp) | DevSecOps, EASM & Pentest Agents | Certificate Transparency (`crt.sh` + CertSpotter fallback) + Public RDAP | `actor-start`, `domain-recon-completed`, `subdomain-discovered`, `mcp-bundle-generated` | `ssl_ct_subdomain_recon_mcp` |
| [`actors/github-bounty-oss-intel-mcp`](./actors/github-bounty-oss-intel-mcp) | DevTools Product Teams, OSS Maintainers & Bounty Hunters | GitHub Official REST API v3 (`/repos`, `/releases`, `/issues`, `/search`) | `actor-start`, `repo-analyzed`, `intel-item-extracted`, `mcp-bundle-generated` | `github_bounty_oss_intel_mcp` |

---

## Factory Architecture

Every Actor directory under `actors/<actor-name>/` is **100% self-contained** for `docker build` and `apify push`:

```text
actors/<actor-name>/
├── .actor/
│   ├── actor.json           # Apify Actor Specification v1 + dataset table view
│   ├── input_schema.json    # Strict Apify Input Schema v1 (Store UI form)
│   └── pay_per_event.json   # PPE billing events & suggested USD pricing
├── src/
│   ├── core.js              # Pure, dependency-injectable fetch/parse/Markdown logic
│   ├── main.js              # Actor orchestration, PPE charge() triggers & outputs
│   └── runtime.js           # Dual-mode runtime: real Apify SDK v3 + zero-config local mode
├── Dockerfile               # Lightweight node:20-alpine production container (non-root)
├── mcp_tool_schema.json     # Standard MCP Tool Input/Output schema
├── package.json             # Declares official `apify` v3 SDK dependency
└── README.md                # High-converting English Apify Store product page
```

Shared factory tooling:
- `packages/actor-runtime/runtime.js` — Canonical dual-mode Apify PPE runtime synced into each Actor via `npm run sync:runtime`.
- `tests/` — Zero-network deterministic test suite (`node --test`).
- `scripts/verify_all_actors.mjs` — Unified manifest + schema + runtime-parity + unit-test QA gate.
- `scripts/live_smoke.mjs` — Real public API smoke harness across all 3 Actors (+ optional `--docker` build test).
- `docs/apify-launch-report.md` — Verification report, PPE gross margin economics, and 5-minute `apify push` launch checklist.

---

## Quickstart (Zero Config, Node.js 20+)

```bash
# 1. Run full manifest audit + 19 offline deterministic unit tests
npm run verify

# 2. Run live public API smoke tests across all 3 actors (outputs saved to storage/smoke_runs/)
npm run smoke

# 3. Run any single Actor standalone with custom JSON input
node actors/sec-edgar-filings-mcp/src/main.js --input-json '{"tickers":["AAPL"],"maxFilingsPerTicker":3}'
node actors/ssl-ct-subdomain-recon-mcp/src/main.js --input-json '{"domains":["iana.org"],"maxSubdomains":10}'
node actors/github-bounty-oss-intel-mcp/src/main.js --input-json '{"repos":["apify/crawlee"],"mode":"releases","maxItemsPerRepo":3}'
```

See [`docs/apify-launch-report.md`](./docs/apify-launch-report.md) for full test results, PPE margin calculations, and step-by-step Apify Store publishing instructions.
