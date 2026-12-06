# Unified ATS Career-Site Jobs Scraper — Greenhouse, Lever, Ashby, Workday & SmartRecruiters

Scrape real-time job postings directly from the **5 major enterprise & high-growth ATS platforms** — **Greenhouse**, **Lever**, **Ashby**, **SmartRecruiters**, and **Workday** — and normalize every role into **one clean, B2B hiring intelligence schema**.

No headless browsers. No fragile HTML DOM selectors. No residential proxy burn. This Actor queries official public ATS JSON APIs directly, parses structured & unstructured compensation ranges, classifies remote/hybrid/onsite policies, and extracts engineering tech-stack tags automatically.

---

## Why Choose Unified ATS Career-Site Jobs Scraper?

Most job scrapers charge **$12+ per 1,000 jobs** (or burn compute units launching headless Chrome for every career page) and still force you to reconcile 5 different schemas.

| Capability | Unified ATS Jobs Scraper | Typical Browser / Aggregator Competitors |
| :--- | :--- | :--- |
| **Pricing (Pay-Per-Event)** | **$0.003 / job ($3.00 per 1,000 jobs)** | $10.00 – $15.00 per 1,000 jobs + proxy fees |
| **ATS Coverage (1 Actor)** | Greenhouse, Lever, Ashby, SmartRecruiters, Workday | Separate actors per ATS or stale aggregators |
| **Data Freshness** | Real-time directly from company career boards | 24–72h aggregator lag & ghost listings |
| **Execution Engine** | Pure JSON HTTP (10x faster, ~50MB RAM) | Heavy Playwright/Puppeteer browsers |
| **Hiring Intelligence Enrichment** | Salary min/max/currency, `remoteType`, 80+ `techStackTags`, clean Markdown | Raw HTML blobs only |
| **Security** | Strict SSRF allowlist on official ATS hosts & redirects | Open arbitrary URL fetching |

---

## Supported ATS Platforms & Auto-Detection

Set `"platform": "auto"` with any career-site URL, or pass explicit `{ "platform", "companySlug" }` targets:

| ATS Platform | Accepted URL Formats | Official Public Endpoint |
| :--- | :--- | :--- |
| **Greenhouse** | `https://boards.greenhouse.io/{slug}`<br>`https://job-boards.greenhouse.io/{slug}` | `boards-api.greenhouse.io/v1/boards/{slug}/jobs?content=true` |
| **Lever** | `https://jobs.lever.co/{slug}`<br>`https://jobs.eu.lever.co/{slug}` | `api.lever.co/v0/postings/{slug}?mode=json` |
| **Ashby** | `https://jobs.ashbyhq.com/{slug}` | `api.ashbyhq.com/posting-api/job-board/{slug}?includeCompensation=true` |
| **SmartRecruiters** | `https://jobs.smartrecruiters.com/{slug}` | `api.smartrecruiters.com/v1/companies/{slug}/postings` |
| **Workday** | `https://{tenant}.wd{N}.myworkdayjobs.com/{site}`<br>`https://{tenant}.wd{N}.myworkdayjobs.com/en-US/{site}` | `POST /wday/cxs/{tenant}/{site}/jobs` (auto-paginated) |

---

## Input Example (JSON)

```json
{
  "targets": [
    { "platform": "greenhouse", "companySlug": "stripe" },
    { "platform": "auto", "url": "https://jobs.lever.co/spotify" },
    { "platform": "ashby", "companySlug": "openai" },
    { "platform": "smartrecruiters", "companySlug": "BoschGroup" },
    { "platform": "auto", "url": "https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite" }
  ],
  "keywordInclude": ["Engineer", "TypeScript", "Python", "AI"],
  "keywordExclude": ["Intern", "Unpaid"],
  "remoteOnly": false,
  "locationFilter": "",
  "maxJobsPerCompany": 50,
  "includeDescription": true
}
```

### Input Parameters

- **`targets`** *(array)*: Mix of career URL strings or `{ platform, companySlug, url, companyName }` objects.
- **`careerUrls`** *(string[])*: Optional convenience list of direct ATS URLs merged into `targets` with automatic platform detection.
- **`keywordInclude`** *(string[])*: Keep jobs matching at least one keyword across title, department, location, tech stack tags, and description.
- **`keywordExclude`** *(string[])*: Exclude jobs matching any keyword across title, department, or description.
- **`remoteOnly`** *(boolean)*: Keep only postings classified as `remoteType: "remote"`.
- **`locationFilter`** *(string)*: Case-insensitive substring filter on `location` (e.g. `"San Francisco"`, `"London"`, `"Europe"`).
- **`maxJobsPerCompany`** *(integer, default `100`)*: Maximum normalized jobs emitted per company target.
- **`includeDescription`** *(boolean, default `true`)*: Include `descriptionText` and `descriptionMarkdown` (setting `false` skips per-job detail requests on SmartRecruiters & Workday for ultra-fast listing sweeps).

---

## Normalized B2B Output Schema (JSON)

Every posting across all 5 ATS platforms is emitted in the exact same structure:

```json
{
  "jobId": "ashby:openai:8c4c2f92-92ab-4d30-a118-3f1242b94c10",
  "atsPlatform": "ashby",
  "company": "Openai",
  "title": "Staff Software Engineer, Inference Systems",
  "department": "Engineering / Systems",
  "location": "San Francisco, CA",
  "remoteType": "hybrid",
  "employmentType": "Full-time",
  "salaryMin": 320000,
  "salaryMax": 440000,
  "salaryCurrency": "USD",
  "salaryRaw": "$320K – $440K • Offers Equity",
  "techStackTags": ["Python", "Rust", "C++", "Kubernetes", "PyTorch", "CUDA"],
  "postedAt": "2026-11-18T17:42:00.000Z",
  "updatedAt": "2026-11-18T17:42:00.000Z",
  "applyUrl": "https://jobs.ashbyhq.com/openai/8c4c2f92-92ab-4d30-a118-3f1242b94c10/application",
  "descriptionText": "About the Team\nWe build high-throughput GPU inference infrastructure...",
  "descriptionMarkdown": "### About the Team\n\nWe build high-throughput GPU inference infrastructure...",
  "scrapedAt": "2026-12-06T14:25:00.000Z"
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `job-scraped` | Charged once per normalized job posting pushed to the dataset | **$0.003** |

- **100 jobs** = `$0.30`
- **1,000 jobs** = `$3.00` (4x cheaper than $12/1k competitors)
- **Zero charge** for filtered-out jobs or empty boards. Respects Apify's `maxTotalChargeUsd` budget limit automatically.

---

## Automation: n8n, Clay, Make & AI Agents (MCP)

### 1. n8n / Make / Clay Webhook Pipeline

Trigger this Actor on a schedule via the Apify REST API to detect new B2B buying signals (e.g. a target account suddenly hiring Kubernetes, Snowflake, or AI engineers):

```bash
curl -X POST "https://api.apify.com/v2/acts/<your-username>~ats-jobs-scraper/run-sync-get-dataset-items?token=${APIFY_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "targets": [
      { "platform": "greenhouse", "companySlug": "stripe" },
      { "platform": "ashby", "companySlug": "linear" }
    ],
    "keywordInclude": ["TypeScript", "Rust", "AI"],
    "maxJobsPerCompany": 25
  }'
```

In **n8n**:
1. Add the official **Apify** node → **Run an Actor and get dataset**.
2. Pass your target company list from CRM / Airtable / HubSpot into `targets`.
3. Filter on `techStackTags` or `salaryMin` and route high-intent accounts to Slack, Clay, or Salesforce.

### 2. Model Context Protocol (MCP) for Claude Desktop, Cursor & Autonomous Agents

Connect this Actor directly to Claude Desktop, Cursor, or any MCP-compatible AI agent using the Apify Hosted MCP Server:

```json
{
  "mcpServers": {
    "apify-ats-jobs": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-username>/ats-jobs-scraper",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

Example agent prompt:
> *"Check Stripe, Linear, and Anthropic's live ATS boards for remote Rust or PyTorch roles paying over $200k and summarize their current hiring velocity by department."*

---

## Common B2B Use Cases

1. **Sales & Technographic Intent Signals**: Detect when target accounts adopt Snowflake, Databricks, Kubernetes, or PyTorch by monitoring their engineering job specs daily.
2. **Recruiting & Executive Search Automation**: Aggregate live, verified reqs directly from client ATS boards with salary bands and clean apply links.
3. **Competitive Hiring Intelligence**: Track department expansion (AI, Sales, Security, Enterprise) across rival companies in real time.
4. **Job Board Aggregation**: Power niche vertical job boards (Remote AI, Rust/Systems, Climate Tech) with zero-lag direct ATS feeds.
