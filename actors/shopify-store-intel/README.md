# Shopify & WooCommerce Store Leads & Catalog Intelligence

Turn any list of **Shopify** or **WooCommerce** store URLs into enriched **B2B ecommerce leads**, **SKU & pricing benchmarks**, and **marketing tech-stack intelligence** in seconds—no headless browser overhead, built-in SSRF security, and transparent **Pay-Per-Event (PPE)** billing (`$0.0035` per store analyzed).

Built for **Shopify & Ecommerce Agencies**, **B2B SaaS Sales Teams**, **Brand Aggregators**, **Market Researchers**, and **Dropshipping / Product Research Teams**.

---

## Why Use This Actor?

- **Dual-Platform Intelligence (Shopify + WooCommerce)**:
  - **Shopify Engine**: Automatically detects Shopify storefronts (including headless & custom-domain shops), extracts active theme name, `myshopify.com` domain, currency, and country, and queries public `/products.json`, `/collections.json`, and `/meta.json` endpoints.
  - **WooCommerce Engine**: Detects WooCommerce storefronts and queries the public WooCommerce Store API (`/wp-json/wc/store/v1/products` & categories) with automatic minor-unit price conversion and a graceful **HTML + JSON-LD fallback** when the REST API is restricted.
- **Actionable Catalog & Pricing Distribution**:
  - Computes `productCountSampled`, `variantCount` (SKUs), `collectionCount`, `priceMin`, `priceMedian`, `priceMax`, `priceAvg`, `inStockRatio`, `topVendors`, `topProductTypes`, `newestProductPublishedAt`, and a structured `productsSample` of top products.
- **30+ High-Value Ecommerce Apps, Ad Pixels & Growth Signals**:
  - Fingerprints **Email & SMS** (Klaviyo, Omnisend, Mailchimp, Attentive, Postscript, Privy), **Subscriptions & Returns** (Recharge, Skio, Loop Returns), **Reviews** (Judge.me, Yotpo, Loox, Okendo, Stamped), **Helpdesk** (Gorgias, Zendesk, Intercom), **Ad & Analytics Pixels** (Meta Pixel, TikTok Pixel, Google Ads / GA4, GTM, Pinterest Tag, Snapchat Pixel, Hotjar, Microsoft Clarity, Triple Whale), **Builders & Mobile** (Tapcart, Shogun, PageFly, Rebuy), and **BNPL / Express Checkout** (Affirm, Klarna, Shop Pay, Afterpay).
- **Store Maturity Score (0–100) & Estimated Tier**:
  - Automatically segments prospects into `starter`, `growing`, `established`, or `enterprise_signal` based on custom domain presence, catalog depth, app stack sophistication, paid ad pixel spend signals, and contact completeness.
- **Verified B2B Contact Leads & Social Profiles**:
  - Crawls homepage plus `/pages/contact`, `/pages/contact-us`, `/pages/about`, and `/policies/contact-information` (and WooCommerce equivalents) to extract prioritized business emails (including Cloudflare-obfuscated `data-cfemail`), phone numbers, and clean social links (Instagram, TikTok, Facebook, X, YouTube, Pinterest, LinkedIn).
- **SSRF-Hardened by Default**:
  - Blocks `localhost`, RFC1918 private IPs, IPv6 ULA/link-local, cloud metadata (`169.254.169.254`), non-HTTP(S) schemes, private DNS responses, and malicious redirects.

---

## Use Cases

1. **Ecommerce Agencies (CRO, Paid Media, Email/SMS, Development)**: Qualify store leads that run Meta/TikTok ads (`hasPaidAdPixels: true`) without Klaviyo or Attentive installed, or spot high-SKU stores still missing a reviews/subscriptions stack.
2. **B2B SaaS Sales & Outbound Enrichment**: Enrich CRM prospect lists with verified contact emails, social handles, installed competitor tools (e.g., Recharge vs. Skio, Gorgias vs. Zendesk), and `estimatedTier` for lead routing.
3. **Dropshippers & Competitive Benchmarking**: Track competitor catalog size, median price positioning, compare-at discount rates, stock availability ratios, top vendors, and newly launched products.

---

## Input Example

```json
{
  "storeUrls": [
    "https://allbirds.com",
    "https://www.brooklinen.com",
    "https://www.mvmt.com"
  ],
  "maxProductsPerStore": 100,
  "includeProductsSample": true,
  "productsSampleLimit": 10,
  "extractContacts": true,
  "concurrency": 5
}
```

### Input Parameters

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `storeUrls` | `string[]` | *Required* | List of Shopify or WooCommerce store URLs (or bare domains), up to 500 per run. |
| `maxProductsPerStore` | `integer` | `100` | Maximum products fetched per store catalog API (`1`–`250`). |
| `includeProductsSample` | `boolean` | `true` | Include top products sample array (`title`, `handle`, `url`, `vendor`, `price`, `compareAtPrice`, `available`, `tags`). |
| `productsSampleLimit` | `integer` | `10` | Max products returned in `productsSample` (`1`–`50`). |
| `extractContacts` | `boolean` | `true` | Crawl homepage + contact/about/policy pages for emails, phones, and social profiles. |
| `concurrency` | `integer` | `5` | Number of stores analyzed concurrently (`1`–`20`). |
| `requestTimeoutMs` | `integer` | `15000` | Per-request HTTP timeout in milliseconds (`2000`–`60000`). |
| `proxyConfiguration` | `object` | `{ "useApifyProxy": false }` | Optional Apify Proxy configuration for strict rate-limited or geo-fenced stores. |

---

## Output Example

```json
{
  "inputUrl": "https://allbirds.com",
  "storeUrl": "https://www.allbirds.com",
  "domain": "allbirds.com",
  "storeName": "Allbirds",
  "status": "ok",
  "platform": "shopify",
  "platformConfidence": "high",
  "myshopifyDomain": "allbirds.myshopify.com",
  "themeName": "Allbirds Production",
  "currency": "USD",
  "country": "US",
  "catalogSource": "shopify_products_json",
  "productCountSampled": 100,
  "variantCount": 842,
  "collectionCount": 50,
  "priceMin": 14,
  "priceMedian": 98,
  "priceMax": 175,
  "priceAvg": 94.32,
  "inStockRatio": 0.8741,
  "topVendors": [{ "vendor": "Allbirds", "count": 100 }],
  "topProductTypes": [{ "productType": "Shoes", "count": 72 }],
  "newestProductPublishedAt": "2026-11-28T16:12:00.000Z",
  "detectedApps": [
    "Google Ads / GA4",
    "Google Tag Manager",
    "Klaviyo",
    "Meta Pixel",
    "Shop Pay",
    "TikTok Pixel",
    "Yotpo"
  ],
  "appCount": 7,
  "pixelCount": 4,
  "storeMaturityScore": 91,
  "estimatedTier": "enterprise_signal",
  "primaryEmail": "help@allbirds.com",
  "emails": ["help@allbirds.com"],
  "phones": ["1-888-963-8944"],
  "socialLinks": {
    "instagram": "https://www.instagram.com/allbirds",
    "tiktok": "https://www.tiktok.com/@allbirds",
    "facebook": "https://www.facebook.com/weareallbirds",
    "x": "https://x.com/allbirds",
    "youtube": "https://www.youtube.com/@allbirds",
    "pinterest": "https://www.pinterest.com/weareallbirds",
    "linkedin": "https://www.linkedin.com/company/allbirds"
  }
}
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Price (USD) |
| :--- | :--- | ---: |
| `store-analyzed` | Charged once per store URL analyzed (platform, catalog stats, apps/pixels, maturity score, and B2B contacts). SSRF-blocked or unreachable inputs are not charged. | `$0.0035` |

*Analyze 1,000 ecommerce store leads for just `$3.50` USD.*

---

## MCP Integration (AI Agents)

Connect this Actor directly to Claude, Cursor, or any MCP-compatible AI agent via Apify MCP:

```json
{
  "mcpServers": {
    "shopify-store-intel": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://mcp.apify.com/?actors=<your-apify-username>/shopify-store-intel",
        "--header",
        "Authorization: Bearer ${APIFY_TOKEN}"
      ]
    }
  }
}
```

---

## Legal & Ethical Compliance

This Actor only accesses publicly available storefront HTML, public Shopify JSON endpoints (`/products.json`, `/collections.json`, `/meta.json`), public WooCommerce Store API endpoints, and public contact pages. It does not bypass authentication, paywalls, or CAPTCHAs.
