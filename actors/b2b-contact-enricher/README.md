# B2B Website Contact, Verified Email & Tech-Stack Enricher — Faster, Cleaner Alternative with Built-in MX Verification

Extract **decision-maker & business contact details**, **live DNS-verified emails (MX / SPF / DMARC)**, **social profiles**, **JSON-LD company metadata**, and **60+ SaaS & e-commerce tech-stack fingerprints** from hundreds of company websites in seconds — without headless browser overhead.

Built for **B2B Sales Ops**, **RevOps**, **Lead Enrichment Pipelines**, **SDR / Outbound Teams**, **VC / PE Deal Sourcing**, and **CRM / n8n / Make / AI Agent workflows**.

---

## Why Choose This Enricher?

- **10x Faster & Cheaper Than Headless Browser Scrapers**: Uses lean, concurrent HTTP + Cheerio HTML parsing instead of spawning Chromium instances. Enrich hundreds of domains per run at a fraction of the compute cost.
- **Smart High-Signal Page Discovery**: Crawls the homepage first, then automatically discovers and prioritizes `/contact`, `/contact-us`, `/about`, `/about-us`, `/team`, `/leadership`, `/impressum`, `/legal`, `/privacy`, and `/support` strictly within the same root domain.
- **Built-In Live Email Deliverability (DNS MX / SPF / DMARC)**: Automatically checks live DNS `MX`, `SPF` (`v=spf1`), and `_dmarc` TXT records, identifies the company's mail provider (**Google Workspace**, **Microsoft 365**, **Proofpoint**, **Mimecast**, **Zoho**, **Fastmail**, **Proton Mail**, **Amazon SES**, etc.), and flags `valid_mx`, `no_mx`, or `disposable` before emails ever enter your sequencer.
- **Noise-Free Contact Extraction & Ranking**: Parses `mailto:`, visible text, obfuscated `[at]`/`(at)` patterns, Cloudflare `data-cfemail`, and JSON-LD `Organization`/`ContactPoint` schemas. Strips junk asset strings (`@2x.png`, `sentry.io`, `wixpress.com`, `example.com`), classifies emails (`sales`, `personal_likely`, `general`, `press`, `support`, `disposable`), and ranks the best business contact email first.
- **60+ B2B / SaaS / E-Commerce Tech-Stack Fingerprints**: Detects **Shopify, WooCommerce, Webflow, WordPress, Next.js, Stripe, HubSpot, Salesforce, Intercom, Zendesk, Segment, PostHog, Google Analytics 4, Meta Pixel, TikTok Pixel, Klaviyo, Cloudflare, Vercel, AWS CloudFront, Drift, Crisp, Hotjar, Calendly**, and more from HTTP headers, meta tags, scripts, and HTML.
- **Enterprise SSRF-Hardened Crawler**: Validates URL schemes, blocks private/loopback/link-local/cloud-metadata IPv4 & IPv6 ranges (including IPv4-mapped IPv6 and DNS rebinding), and re-validates every HTTP redirect hop.

---

## Input Example

Provide bare domains (`"stripe.com"`) or full URLs (`"https://linear.app"`) in `domains` (or `urls`):

```json
{
  "domains": [
    "https://stripe.com",
    "https://linear.app"
  ],
  "maxPagesPerSite": 5,
  "verifyEmailsDns": true,
  "detectTechStack": true,
  "concurrency": 5,
  "proxyConfiguration": {
    "useApifyProxy": false
  }
}
```

### Input Parameters

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `domains` | `string[]` | `["https://stripe.com", "https://linear.app"]` | Company domains or website URLs to enrich (up to 1,000 per run). |
| `urls` | `string[]` | `[]` | Optional alias merged and deduplicated with `domains`. |
| `maxPagesPerSite` | `integer` | `5` | Maximum pages crawled per company (homepage + prioritized contact/about/team/legal pages). |
| `verifyEmailsDns` | `boolean` | `true` | Perform live DNS `MX`, `SPF`, and `DMARC` verification and mail-provider identification. |
| `detectTechStack` | `boolean` | `true` | Fingerprint 60+ B2B/SaaS/e-commerce technologies per website. |
| `concurrency` | `integer` | `5` | Number of company websites enriched concurrently (1–25). |
| `requestTimeoutMs` | `integer` | `15000` | Per-page HTTP fetch timeout in milliseconds. |
| `proxyConfiguration` | `object` | `{ "useApifyProxy": false }` | Optional Apify Proxy or custom proxy configuration. |

---

## Output Example

Each dataset item represents one enriched company website:

```json
{
  "input": "https://stripe.com",
  "domain": "stripe.com",
  "websiteUrl": "https://stripe.com/",
  "status": "enriched",
  "error": null,
  "company": {
    "name": "Stripe",
    "description": "Financial infrastructure to grow your revenue.",
    "logo": "https://images.ctfassets.net/.../logo.png",
    "address": "354 Oyster Point Blvd, South San Francisco, CA 94080, US",
    "sameAs": [
      "https://twitter.com/stripe",
      "https://www.linkedin.com/company/stripe"
    ]
  },
  "primaryEmail": "sales@stripe.com",
  "primaryEmailCategory": "sales",
  "primaryEmailStatus": "valid_mx",
  "mailProvider": "Google Workspace",
  "emails": [
    {
      "email": "sales@stripe.com",
      "domain": "stripe.com",
      "category": "sales",
      "score": 135,
      "source": "mailto",
      "foundOn": "https://stripe.com/contact",
      "deliverabilityStatus": "valid_mx",
      "mailProvider": "Google Workspace",
      "mxValid": true,
      "hasSpf": true,
      "hasDmarc": true
    }
  ],
  "domainDns": {
    "domain": "stripe.com",
    "deliverabilityStatus": "valid_mx",
    "mailProvider": "Google Workspace",
    "mxValid": true,
    "mxHosts": ["aspmx.l.google.com", "alt1.aspmx.l.google.com"],
    "hasSpf": true,
    "spfRecord": "v=spf1 include:_spf.google.com ~all",
    "hasDmarc": true,
    "dmarcRecord": "v=DMARC1; p=reject; ..."
  },
  "phones": ["+1-888-926-2289"],
  "socialLinks": {
    "linkedin": "https://www.linkedin.com/company/stripe",
    "twitter_x": "https://x.com/stripe",
    "github": "https://github.com/stripe",
    "facebook": null,
    "instagram": null,
    "youtube": "https://www.youtube.com/stripe",
    "tiktok": null
  },
  "socialProfiles": [
    "https://www.linkedin.com/company/stripe",
    "https://x.com/stripe",
    "https://github.com/stripe",
    "https://www.youtube.com/stripe"
  ],
  "techStack": ["Contentful", "Stripe", "Cloudflare"],
  "techStackCount": 3,
  "techStackDetails": [
    {
      "name": "Stripe",
      "category": "Payments",
      "confidence": "high",
      "evidence": ["script:https://js.stripe.com/v3/"]
    }
  ],
  "pagesCrawled": 5,
  "crawledUrls": [
    "https://stripe.com/",
    "https://stripe.com/contact",
    "https://stripe.com/about",
    "https://stripe.com/privacy",
    "https://stripe.com/legal"
  ],
  "enrichedAt": "2026-12-06T14:30:00.000Z"
}
```

---

## Pay-Per-Event (PPE) Pricing

Simple, transparent usage-based pricing — you only pay for successfully enriched company websites:

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `site-enriched` | Charged once per company domain successfully crawled and enriched | `$0.0025` |

- **100 companies enriched**: `$0.25`
- **1,000 companies enriched**: `$2.50`
- Blocked/SSRF or unreachable domains are **not charged**.

---

## Tech-Stack Coverage (60+ Technologies)

- **E-Commerce**: Shopify, WooCommerce, BigCommerce, Magento, Squarespace
- **CMS & Site Builders**: Webflow, WordPress, Wix, Framer, Ghost, Contentful, Sanity, Drupal
- **Frameworks**: Next.js, Nuxt, Gatsby, Astro, React, Vue.js, Tailwind CSS
- **Payments**: Stripe, PayPal, Paddle, Chargebee
- **CRM & Marketing**: HubSpot, Salesforce / Pardot, Marketo, Klaviyo, Mailchimp, Clearbit, 6sense
- **Chat, Support & Scheduling**: Intercom, Zendesk, Drift, Crisp, Freshdesk, Calendly, Chili Piper
- **Analytics & Pixels**: Google Analytics 4, Google Tag Manager, Segment, PostHog, Mixpanel, Amplitude, Hotjar, FullStory, Microsoft Clarity, Plausible, Meta Pixel, TikTok Pixel, LinkedIn Insight Tag
- **Monitoring & Infrastructure**: Sentry, Datadog RUM, Cloudflare, Vercel, Netlify, AWS CloudFront, Fastly, Google reCAPTCHA, Cloudflare Turnstile

---

## Responsible Crawling & Compliance

This Actor accesses only publicly available HTML pages and standard public DNS records (`MX`, `TXT`). It never performs SMTP RCPT probing, authentication bypass, or private-network scanning, and enforces strict SSRF protection on every request and redirect.
