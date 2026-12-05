# SEC EDGAR Filings, XBRL KPIs & Form 4 Insider MCP Extractor

Extract clean, real-time **SEC EDGAR filings (`10-K`, `10-Q`, `8-K`, `Form 4`)**, normalized **XBRL financial KPIs** with YoY growth, and **LLM-ready Markdown research briefs** directly from official `data.sec.gov` public APIs.

Built from the ground up for **AI Equity Research Agents**, **Quant Pipelines**, **Compliance Monitoring**, and **Model Context Protocol (MCP)** workflows with transparent **Pay-Per-Event (PPE)** billing.

---

## Why Use This Actor?

- **100% Official & Compliant Public Data**: Connects directly to SEC EDGAR `data.sec.gov` and `www.sec.gov` JSON/XML endpoints with mandatory compliant `User-Agent` headers and built-in `< 8 req/s` rate limiting.
- **Zero-Noise XBRL KPI Extraction**: Automatically resolves US-GAAP concept fallbacks to output Revenue, Operating Income, Net Income, Diluted/Basic EPS, Cash, Assets, Liabilities, Stockholders' Equity, and Shares Outstanding with YoY deltas.
- **Parsed Form 4 Insider Trades**: Strips SEC XSL stylesheets automatically to parse raw Form 4 XML into structured insider roles, open-market purchases (`P`), sales (`S`), share counts, prices, and estimated USD trade values.
- **MCP-Native Markdown Output**: Writes an LLM-ready `MCP_BUNDLE.md` alongside structured JSON dataset records so Claude, Cursor, and autonomous research agents can ingest filings immediately without token waste.

---

## Use Cases

1. **AI Investment Research Agents**: Feed structured 10-K/10-Q KPIs and recent 8-K catalysts directly into Claude or GPT via Apify MCP Server.
2. **Insider Buying / Selling Alerts**: Monitor Form 4 open-market executive buys (`P`) and sales (`S`) across watchlists on a daily schedule.
3. **Automated Financial Modeling**: Populate Excel/Postgres/Snowflake pipelines with normalized XBRL financials and direct SEC archive citations.

---

## Input Example

```json
{
  "tickers": ["AAPL", "NVDA"],
  "formTypes": ["10-K", "10-Q", "8-K", "4"],
  "maxFilingsPerTicker": 10,
  "includeFactsSummary": true,
  "parseForm4Details": true,
  "maxForm4ParsesPerTicker": 5,
  "outputFormat": "mcp_markdown"
}
```

## Output Example (Dataset Item)

```json
{
  "recordType": "sec_form4_filing",
  "ticker": "AAPL",
  "cik": "0000320193",
  "companyName": "Apple Inc.",
  "form": "4",
  "accessionNumber": "0000320193-25-000101",
  "filingDate": "2025-10-15",
  "filingUrl": "https://www.sec.gov/Archives/edgar/data/320193/000032019325000101/xslF345X05/form4.xml",
  "insiderDetails": {
    "reportingOwner": {
      "name": "COOK TIMOTHY D",
      "isDirector": true,
      "isOfficer": true,
      "officerTitle": "Chief Executive Officer"
    },
    "transactionCount": 1,
    "totalOpenMarketSaleShares": 50000,
    "totalOpenMarketSaleUsd": 11250000
  }
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Suggested Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Charged once per run startup | `$0.005` |
| `filing-extracted` | Charged per structured SEC filing / Form 4 record | `$0.004` |
| `xbrl-facts-extracted` | Charged per company XBRL financial KPI summary | `$0.015` |
| `mcp-bundle-generated` | Charged once per run when `MCP_BUNDLE.md` is generated | `$0.010` |

*Typical run cost (2 tickers, 10 filings each, XBRL KPIs + MCP Markdown): ~$0.125 USD.*

---

## MCP Integration (Claude Desktop / Cursor / Apify MCP Server)

Add this Actor directly to your MCP client via Apify's hosted MCP Server:

```json
{
  "mcpServers": {
    "apify-sec-edgar": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-apify-username>/sec-edgar-filings-mcp",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

See [`mcp_tool_schema.json`](./mcp_tool_schema.json) for full MCP tool input/output JSON schemas.
