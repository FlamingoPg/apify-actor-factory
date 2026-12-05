# SSL Certificate Transparency Subdomain & RDAP Recon MCP

Zero-deployment **External Attack Surface Management (EASM)** and **SSL Certificate Hygiene** reconnaissance Actor powered 100% by passive, legal, public **Certificate Transparency (CT) Logs** and **Public RDAP Registries**.

Designed for **DevSecOps Teams**, **Penetration Testers**, **SOC Analysts**, and **AI Security Agents** using **Model Context Protocol (MCP)** and **Pay-Per-Event (PPE)** billing.

---

## Key Capabilities

- **Passive Subdomain Enumeration**: Extracts and deduplicates all hostnames and wildcard SANs from `crt.sh` Certificate Transparency logs with automatic fallback to CertSpotter's public CT API when `crt.sh` experiences transient load spikes.
- **SSL Expiry Alerting**: Calculates days remaining until expiration for every discovered hostname and flags certificates expiring within `expiryWarningDays` (default 30 days).
- **Certificate Authority (CA) Distribution**: Summarizes issuer concentration (Let's Encrypt, DigiCert, Google Trust Services, Sectigo, etc.) to spot unauthorized or shadow certificate issuance.
- **Public RDAP Domain Enrichment**: Pulls registrar identity, registration/expiration dates, domain lock statuses (`clientTransferProhibited`), nameservers, and DNSSEC signing status.
- **LLM-Ready MCP Security Brief**: Outputs structured JSON dataset records plus a concise `MCP_BUNDLE.md` report ready for Claude, Cursor, or automated Slack/PagerDuty triage.

---

## Input Example

```json
{
  "domains": ["example.com"],
  "includeExpired": false,
  "expiryWarningDays": 30,
  "includeRdap": true,
  "maxSubdomains": 100,
  "outputFormat": "mcp_markdown"
}
```

## Output Example (Subdomain Asset Record)

```json
{
  "recordType": "ct_subdomain_asset",
  "rootDomain": "example.com",
  "hostname": "api.example.com",
  "isWildcard": false,
  "certificateCount": 4,
  "expiryStatus": "expiring_soon",
  "daysUntilExpiry": 12,
  "issuerOrganization": "Let's Encrypt",
  "notBefore": "2026-09-18T00:00:00.000Z",
  "notAfter": "2026-12-18T00:00:00.000Z"
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Suggested Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Charged once per Actor execution | `$0.005` |
| `domain-recon-completed` | Charged per target root domain analyzed (CT + RDAP) | `$0.020` |
| `subdomain-discovered` | Charged per deduplicated subdomain record | `$0.0005` |
| `mcp-bundle-generated` | Charged once per run when `MCP_BUNDLE.md` is generated | `$0.010` |

*Typical run cost (1 domain with 50 discovered subdomains + RDAP + MCP Brief): ~$0.060 USD.*

---

## MCP Integration

```json
{
  "mcpServers": {
    "apify-ssl-ct-recon": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-apify-username>/ssl-ct-subdomain-recon-mcp",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

## Compliance & Passive-Only Guarantee

This Actor performs **100% passive OSINT** against public Certificate Transparency logs and public RDAP endpoints. It never performs intrusive port scanning, credential stuffing, or unauthorized active probing.
