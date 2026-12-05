# GitHub Cash Bounties, Pain-Point Issues & Release Intel MCP

Turn public GitHub repository activity into structured **commercial product intelligence** and **cash bounty leads**. Powered 100% by the official **GitHub REST API v3**, designed for **Pay-Per-Event (PPE)** monetization and native **Model Context Protocol (MCP)** integration.

---

## Why Use This Actor?

- **Cash Bounty Discovery Engine**: Automatically detects Algora, Polar, IssueHunt, Opire, and `bounty`/`reward`-labeled open issues and parses exact USD reward amounts from labels, titles, and `/bounty $XXX` commands.
- **Ranked User Pain-Point Scoring**: Filters out pull requests and ranks open issues by a composite `painScore` combining total reactions, `+1` upvotes, comment velocity, and severity labels (`security`, `critical`, `regression`, `bug`, `performance`).
- **Release & Breaking-Change Radar**: Tracks recent releases, extracts key bullet highlights, and flags `BREAKING CHANGE` announcements automatically.
- **Repository Health Scoring (0–100 / Grade A–F)**: Scores maintenance velocity, release cadence, license posture, and community traction.
- **Transparent Rate-Limit Handling**: Works out of the box without a token (respecting GitHub's 60 req/hr public tier with clear `rateLimit` telemetry), or accepts an optional `githubToken` for 5,000 req/hr enterprise throughput.

---

## Use Cases

1. **Bounty Hunters & Dev Agencies**: Monitor top Algora/Polar open-source repositories daily for newly posted `$250–$5,000` cash issues.
2. **B2B DevTools & SaaS Product Teams**: Track competitor repos' highest-upvoted pain points and breaking release changes to guide roadmap and GTM messaging.
3. **Engineering Dependency Due Diligence**: Score health and release hygiene of critical open-source dependencies before adoption.

---

## Input Example

```json
{
  "repos": ["apify/crawlee", "calcom/cal.com"],
  "mode": "full",
  "maxItemsPerRepo": 20,
  "minReactions": 2,
  "outputFormat": "mcp_markdown"
}
```

## Output Example (Cash Bounty Record)

```json
{
  "recordType": "github_bounty_issue",
  "repo": "calcom/cal.com",
  "issueNumber": 18421,
  "title": "Fix recurring calendar sync timezone drift",
  "commentsCount": 9,
  "reactionsTotal": 14,
  "labels": ["💎 Bounty", "bug"],
  "painScore": 71.5,
  "isBounty": true,
  "bountyAmountUsd": 750,
  "bountySource": "algora",
  "bountyConfidence": "high",
  "url": "https://github.com/calcom/cal.com/issues/18421"
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Suggested Price (USD) |
| :--- | :--- | ---: |
| `actor-start` | Charged once per Actor execution | `$0.005` |
| `repo-analyzed` | Charged per repository health profile analyzed | `$0.015` |
| `intel-item-extracted` | Charged per bounty, pain-point issue, or release record | `$0.002` |
| `mcp-bundle-generated` | Charged once per run when `MCP_BUNDLE.md` is generated | `$0.010` |

*Typical run cost (1 repo, 20 extracted items + health profile + MCP brief): ~$0.070 USD.*

---

## MCP Integration

```json
{
  "mcpServers": {
    "apify-github-oss-intel": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-apify-username>/github-bounty-oss-intel-mcp",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```
