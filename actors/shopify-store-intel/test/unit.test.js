import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    SsrfError,
    assertSafePublicUrl,
    isBlockedIp,
    normalizeStoreUrl,
    safeFetch,
} from '../src/ssrf.js';
import { computeCatalogStats, computePriceStats, parsePrice } from '../src/stats.js';
import {
    detectShopify,
    extractShopifyHtmlMetadata,
    parseShopifyCollectionsJson,
    parseShopifyMetaJson,
    parseShopifyProductsJson,
} from '../src/shopify.js';
import {
    detectWooCommerce,
    parseWooCategoriesJson,
    parseWooHtmlFallback,
    parseWooStoreApiProducts,
} from '../src/woocommerce.js';
import { computeStoreMaturity, detectAppsAndPixels } from '../src/fingerprints.js';
import {
    decodeCloudflareEmail,
    extractEmailsFromHtml,
    extractPhonesFromHtml,
    extractSocialLinksFromHtml,
    mergeContacts,
} from '../src/contacts.js';
import { analyzeStore } from '../src/analyzer.js';
import {
    PPE_EVENT_STORE_ANALYZED,
    PPE_UNIT_PRICE_USD,
    executeActor,
    safeChargeEvent,
} from '../src/main.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTOR_DIR = resolve(__dirname, '..');

function mockResponse(body, { status = 200, headers = {} } = {}) {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    const hdrs = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: {
            get: (k) => hdrs.get(String(k).toLowerCase()) ?? null,
            forEach: (cb) => hdrs.forEach((v, k) => cb(v, k)),
        },
        text: async () => text,
    };
}

const PUBLIC_DNS = async () => [{ address: '23.227.38.65' }];

// =========================================================================
// 1. Price Distribution Math & Catalog Stats
// =========================================================================

test('computePriceStats calculates min, median (odd & even), max, avg accurately', () => {
    const odd = computePriceStats([100, 20, 50]);
    assert.deepEqual(odd, {
        priceMin: 20,
        priceMedian: 50,
        priceMax: 100,
        priceAvg: 56.67,
    });

    const even = computePriceStats(['$10.50', '20.00', '30.50', '100']);
    assert.deepEqual(even, {
        priceMin: 10.5,
        priceMedian: 25.25,
        priceMax: 100,
        priceAvg: 40.25,
    });

    assert.equal(parsePrice('49,99 €'), 49.99);
    assert.equal(parsePrice('$1,299.50'), 1299.5);
    assert.equal(parsePrice('not-a-price'), null);
    assert.deepEqual(computePriceStats([]), {
        priceMin: null,
        priceMedian: null,
        priceMax: null,
        priceAvg: null,
    });
});

// =========================================================================
// 2. Shopify Detection, /products.json, /collections.json & /meta.json
// =========================================================================

test('Shopify detection & metadata extraction parses theme, shop, currency, country', () => {
    const html = `
        <html>
          <head>
            <script src="https://cdn.shopify.com/s/files/1/app.js"></script>
            <script>
              window.Shopify = window.Shopify || {};
              Shopify.shop = "acme-gear.myshopify.com";
              Shopify.theme = {"name":"Dawn Enterprise","id":123456};
              Shopify.currency = {"active":"USD","rate":"1.0"};
              Shopify.country = "US";
            </script>
          </head>
        </html>
    `;
    const headers = { 'x-shopify-stage': 'production', 'x-shopid': '998877' };

    const det = detectShopify(html, headers);
    assert.equal(det.isShopify, true);
    assert.equal(det.confidence, 'high');
    assert.ok(det.signals.includes('header:x-shopify-stage'));
    assert.ok(det.signals.includes('html:Shopify.shop'));

    const meta = extractShopifyHtmlMetadata(html);
    assert.deepEqual(meta, {
        myshopifyDomain: 'acme-gear.myshopify.com',
        themeName: 'Dawn Enterprise',
        currency: 'USD',
        country: 'US',
    });
});

test('Shopify /products.json, /collections.json, and /meta.json parsing + catalog stats', () => {
    const productsPayload = {
        products: [
            {
                id: 1,
                title: 'Merino Runner',
                handle: 'merino-runner',
                vendor: 'Acme Footwear',
                product_type: 'Shoes',
                tags: ['wool', 'bestseller'],
                published_at: '2026-09-01T10:00:00Z',
                images: [{ src: 'https://cdn.shopify.com/runner.jpg' }],
                variants: [
                    { id: 11, price: '98.00', compare_at_price: '120.00', available: true },
                    { id: 12, price: '98.00', compare_at_price: '120.00', available: false },
                ],
            },
            {
                id: 2,
                title: 'Trail Sneaker',
                handle: 'trail-sneaker',
                vendor: 'Acme Footwear',
                product_type: 'Shoes',
                tags: 'trail, waterproof',
                published_at: '2026-10-15T12:30:00Z',
                images: [{ src: 'https://cdn.shopify.com/trail.jpg' }],
                variants: [
                    { id: 21, price: '140.00', compare_at_price: null, available: true },
                ],
            },
            {
                id: 3,
                title: 'Everyday Socks',
                handle: 'everyday-socks',
                vendor: 'Acme Essentials',
                product_type: 'Accessories',
                tags: ['socks'],
                published_at: '2026-08-10T08:00:00Z',
                images: [],
                variants: [
                    { id: 31, price: '18.00', compare_at_price: null, available: true },
                ],
            },
        ],
    };

    const parsedProducts = parseShopifyProductsJson(productsPayload, 'https://acmegear.com');
    assert.equal(parsedProducts.length, 3);
    assert.equal(parsedProducts[0].url, 'https://acmegear.com/products/merino-runner');
    assert.equal(parsedProducts[0].compareAtPrice, 120);
    assert.deepEqual(parsedProducts[1].tags, ['trail', 'waterproof']);

    const parsedCols = parseShopifyCollectionsJson({
        collections: [
            { handle: 'shoes', title: 'Shoes', products_count: 25 },
            { handle: 'accessories', title: 'Accessories', products_count: 10 },
        ],
    }, 'https://acmegear.com');
    assert.equal(parsedCols.collectionCount, 2);
    assert.equal(parsedCols.collectionsSample[0].url, 'https://acmegear.com/collections/shoes');

    const parsedMeta = parseShopifyMetaJson({
        name: 'Acme Gear',
        myshopify_domain: 'acme-gear.myshopify.com',
        currency: 'USD',
        country: 'US',
        published_products_count: 150,
        published_collections_count: 12,
    });
    assert.equal(parsedMeta.publishedProductsCount, 150);

    const stats = computeCatalogStats(parsedProducts, {
        includeProductsSample: true,
        productsSampleLimit: 2,
        collectionCount: parsedCols.collectionCount,
    });
    assert.equal(stats.productCountSampled, 3);
    assert.equal(stats.variantCount, 4);
    assert.equal(stats.collectionCount, 2);
    assert.equal(stats.priceMin, 18);
    assert.equal(stats.priceMedian, 98);
    assert.equal(stats.priceMax, 140);
    assert.equal(stats.priceAvg, 85.33);
    assert.equal(stats.inStockRatio, 0.75); // 3 of 4 variants available
    assert.deepEqual(stats.topVendors, [
        { vendor: 'Acme Footwear', count: 2 },
        { vendor: 'Acme Essentials', count: 1 },
    ]);
    assert.deepEqual(stats.topProductTypes, [
        { productType: 'Shoes', count: 2 },
        { productType: 'Accessories', count: 1 },
    ]);
    assert.equal(stats.newestProductPublishedAt, '2026-10-15T12:30:00.000Z');
    assert.equal(stats.productsSample.length, 2);
});

// =========================================================================
// 3. WooCommerce Detection, Store API Parsing & Graceful HTML Fallback
// =========================================================================

test('WooCommerce detection & Store API minor-unit price parsing', () => {
    const wooHtml = `
        <html>
          <head>
            <meta name="generator" content="WooCommerce 9.2.1" />
            <link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css" />
          </head>
          <body class="woocommerce-page"></body>
        </html>
    `;
    const det = detectWooCommerce(wooHtml, {});
    assert.equal(det.isWooCommerce, true);
    assert.equal(det.confidence, 'high');

    const storeApiPayload = [
        {
            name: 'Artisan Espresso Roast',
            slug: 'artisan-espresso-roast',
            permalink: 'https://roastco.example/product/artisan-espresso-roast/',
            prices: {
                price: '1850',
                regular_price: '2200',
                currency_code: 'USD',
                currency_minor_unit: 2,
            },
            is_in_stock: true,
            categories: [{ name: 'Whole Bean' }],
            tags: [{ name: 'dark-roast' }],
            variations: [{ id: 1 }, { id: 2 }],
            images: [{ src: 'https://roastco.example/espresso.jpg' }],
        },
        {
            name: 'Ceramic Pour Over',
            slug: 'ceramic-pour-over',
            permalink: 'https://roastco.example/product/ceramic-pour-over/',
            prices: {
                price: '4500',
                regular_price: '4500',
                currency_code: 'USD',
                currency_minor_unit: 2,
            },
            is_in_stock: false,
            categories: [{ name: 'Brew Gear' }],
            tags: [],
            variations: [],
            images: [],
        },
    ];

    const parsed = parseWooStoreApiProducts(storeApiPayload, 'https://roastco.example');
    assert.equal(parsed.currency, 'USD');
    assert.equal(parsed.products.length, 2);
    assert.equal(parsed.products[0].price, 18.5);
    assert.equal(parsed.products[0].compareAtPrice, 22);
    assert.equal(parsed.products[0].variantCount, 2);
    assert.equal(parsed.products[1].price, 45);
    assert.equal(parsed.products[1].available, false);

    const cats = parseWooCategoriesJson([
        { name: 'Whole Bean', slug: 'whole-bean', count: 14 },
        { name: 'Brew Gear', slug: 'brew-gear', count: 8 },
    ], 'https://roastco.example');
    assert.equal(cats.collectionCount, 2);
});

test('WooCommerce graceful HTML fallback parses product cards & JSON-LD when Store API is unavailable', () => {
    const htmlWithCards = `
        <html><body>
          <ul class="products">
            <li class="product instock">
              <a href="/product/linen-shirt/">
                <h2 class="woocommerce-loop-product__title">Linen Shirt</h2>
                <span class="woocommerce-Price-amount"><span class="woocommerce-Price-currencySymbol">$</span>65.00</span>
              </a>
            </li>
            <li class="product outofstock">
              <a href="/product/wool-coat/">
                <h2 class="woocommerce-loop-product__title">Wool Coat</h2>
                <del><span class="woocommerce-Price-amount"><span class="woocommerce-Price-currencySymbol">$</span>240.00</span></del>
                <ins><span class="woocommerce-Price-amount"><span class="woocommerce-Price-currencySymbol">$</span>180.00</span></ins>
              </a>
            </li>
          </ul>
        </body></html>
    `;
    const fallback = parseWooHtmlFallback(htmlWithCards, 'https://wooshop.example');
    assert.equal(fallback.currency, 'USD');
    assert.equal(fallback.products.length, 2);
    assert.equal(fallback.products[0].title, 'Linen Shirt');
    assert.equal(fallback.products[0].price, 65);
    assert.equal(fallback.products[0].available, true);
    assert.equal(fallback.products[1].price, 180);
    assert.equal(fallback.products[1].compareAtPrice, 240);
    assert.equal(fallback.products[1].available, false);
});

// =========================================================================
// 4. App & Pixel Fingerprinting + Store Maturity Scoring
// =========================================================================

test('detectAppsAndPixels detects 25+ ecommerce apps/pixels and computes accurate maturity tiers', () => {
    const richHtml = `
        <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
        <script src="https://cdn.attn.tv/brand/dtag.js"></script>
        <script src="https://static.rechargecdn.com/assets/static/js/widget.min.js"></script>
        <script src="https://cdn.loopreturns.com/loop.js"></script>
        <script src="https://staticw2.yotpo.com/abc/widget.js"></script>
        <script src="https://config.gorgias.chat/gorgias-chat-bundle.js"></script>
        <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
        <script>fbq('init', '123456');</script>
        <script src="https://analytics.tiktok.com/i18n/pixel/events.js"></script>
        <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-XYZ999"></script>
        <script src="https://s.pinimg.com/ct/core.js"></script>
        <script src="https://sc-static.net/scevent.min.js"></script>
        <script src="https://static.hotjar.com/c/hotjar-123.js"></script>
        <script src="https://www.clarity.ms/tag/abc123"></script>
        <script src="https://cdn1.affirm.com/js/v2/affirm.js"></script>
        <script src="https://x.klarnacdn.net/kp/lib/v1/api.js"></script>
        <div class="shopify-payment-terms">shop_pay</div>
    `;

    const apps = detectAppsAndPixels(richHtml, {});
    const expected = [
        'Affirm',
        'Google Ads / GA4',
        'Google Tag Manager',
        'Gorgias',
        'Hotjar',
        'Klarna',
        'Klaviyo',
        'Loop Returns',
        'Meta Pixel',
        'Microsoft Clarity',
        'Pinterest Tag',
        'Recharge',
        'Shop Pay',
        'Snapchat Pixel',
        'TikTok Pixel',
        'Yotpo',
        'Attentive',
    ];
    for (const name of expected) {
        assert.ok(apps.detectedApps.includes(name), `Expected to detect ${name}`);
    }
    assert.equal(apps.growthSignals.hasEmailMarketing, true);
    assert.equal(apps.growthSignals.hasSmsMarketing, true);
    assert.equal(apps.growthSignals.hasSubscriptions, true);
    assert.equal(apps.growthSignals.hasReviewsApp, true);
    assert.equal(apps.growthSignals.hasHelpdesk, true);
    assert.equal(apps.growthSignals.hasPaidAdPixels, true);
    assert.equal(apps.growthSignals.hasBnpl, true);

    const enterprise = computeStoreMaturity({
        domain: 'allbirds.com',
        storeUrl: 'https://allbirds.com',
        productCountSampled: 120,
        variantCount: 500,
        collectionCount: 25,
        appsResult: apps,
        emails: ['help@allbirds.com'],
        socialLinks: {
            instagram: 'https://www.instagram.com/allbirds',
            tiktok: 'https://www.tiktok.com/@allbirds',
            facebook: 'https://www.facebook.com/allbirds',
            x: 'https://x.com/allbirds',
        },
    });
    assert.ok(enterprise.storeMaturityScore >= 80);
    assert.equal(enterprise.estimatedTier, 'enterprise_signal');

    const starter = computeStoreMaturity({
        domain: 'newshop.myshopify.com',
        storeUrl: 'https://newshop.myshopify.com',
        productCountSampled: 4,
        variantCount: 4,
        collectionCount: 1,
        appsResult: detectAppsAndPixels('<html><body>Hello</body></html>', {}),
        emails: [],
        socialLinks: {},
    });
    assert.ok(starter.storeMaturityScore < 35);
    assert.equal(starter.estimatedTier, 'starter');
    assert.equal(starter.isCustomDomain, false);
});

// =========================================================================
// 5. Contact & Social Lead Extraction
// =========================================================================

test('Contact extractor extracts emails, Cloudflare cfemail, phones, socials and filters junk', () => {
    // Cloudflare hex encoding for "hello@brand.com" with key 0x2a
    const key = 0x2a;
    const plain = 'hello@brand.com';
    const cfHex = key.toString(16).padStart(2, '0')
        + [...plain].map((c) => (c.charCodeAt(0) ^ key).toString(16).padStart(2, '0')).join('');
    assert.equal(decodeCloudflareEmail(cfHex), plain);

    const html = `
        <html><body>
          <a href="mailto:wholesale@brand.com">Wholesale</a>
          <a href="/cdn-cgi/l/email-protection" data-cfemail="${cfHex}">Email</a>
          <p>Ignore icon@2x.png, noreply@brand.com, test@example.com, err@sentry.io</p>
          <a href="tel:+1 (415) 555-0199">Call us</a>
          <a href="https://facebook.com/sharer/sharer.php?u=x">Share</a>
          <a href="https://www.facebook.com/brandstore">FB</a>
          <a href="https://instagram.com/p/ABC123/">Post</a>
          <a href="https://instagram.com/brandstore">IG</a>
          <a href="https://www.tiktok.com/@brandstore">TT</a>
          <a href="https://twitter.com/intent/tweet?text=hi">Tweet</a>
          <a href="https://x.com/brandstore">X</a>
          <a href="https://www.youtube.com/@brandstore">YT</a>
          <a href="https://www.pinterest.com/brandstore/">Pin</a>
          <a href="https://www.linkedin.com/company/brandstore">LI</a>
        </body></html>
    `;

    const emails = extractEmailsFromHtml(html);
    assert.ok(emails.includes('wholesale@brand.com'));
    assert.ok(emails.includes('hello@brand.com'));
    assert.ok(!emails.some((e) => e.includes('icon@2x') || e.includes('noreply') || e.includes('sentry') || e.includes('example.com')));

    const phones = extractPhonesFromHtml(html);
    assert.equal(phones.length, 1);
    assert.ok(phones[0].includes('415'));

    const socials = extractSocialLinksFromHtml(html);
    assert.equal(socials.instagram, 'https://www.instagram.com/brandstore');
    assert.equal(socials.tiktok, 'https://www.tiktok.com/@brandstore');
    assert.equal(socials.facebook, 'https://www.facebook.com/brandstore');
    assert.equal(socials.x, 'https://x.com/brandstore');
    assert.equal(socials.youtube, 'https://www.youtube.com/@brandstore');
    assert.equal(socials.pinterest, 'https://www.pinterest.com/brandstore');
    assert.equal(socials.linkedin, 'https://www.linkedin.com/company/brandstore');

    const merged = mergeContacts([html], 'brand.com');
    assert.equal(merged.primaryEmail, 'wholesale@brand.com');
});

// =========================================================================
// 6. Strict SSRF Protection
// =========================================================================

test('SSRF guard blocks localhost, private IPs, metadata endpoints, schemes, DNS rebinding & redirects', async () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('10.20.30.40'), true);
    assert.equal(isBlockedIp('172.16.5.4'), true);
    assert.equal(isBlockedIp('192.168.1.10'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('100.64.0.1'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('fc00::1'), true);
    assert.equal(isBlockedIp('fe80::1'), true);
    assert.equal(isBlockedIp('23.227.38.65'), false);

    const blockedUrls = [
        'http://localhost:8080',
        'http://127.0.0.1/products.json',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.5/',
        'http://172.20.1.1/',
        'http://192.168.0.1/',
        'http://[::1]/',
        'http://[::ffff:169.254.169.254]/',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://internal-service.local/',
        'http://redis/',
        'file:///etc/passwd',
        'ftp://example.com/file',
        'https://user:pass@allbirds.com/',
        'http://2130706433/',
    ];

    for (const badUrl of blockedUrls) {
        await assert.rejects(
            () => assertSafePublicUrl(normalizeStoreUrl(badUrl), { dnsLookupImpl: PUBLIC_DNS }),
            SsrfError,
            `Expected SSRF rejection for ${badUrl}`
        );
    }

    // DNS resolving to private IP must be blocked
    await assert.rejects(
        () => assertSafePublicUrl('https://evil-rebind.example', {
            dnsLookupImpl: async () => [{ address: '169.254.169.254' }],
        }),
        SsrfError
    );

    // Redirect hop to metadata IP must be blocked
    const redirectFetch = async () => mockResponse('', {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' },
    });
    await assert.rejects(
        () => safeFetch('https://public-shop.example/', {
            fetchImpl: redirectFetch,
            dnsLookupImpl: PUBLIC_DNS,
        }),
        SsrfError
    );
});

// =========================================================================
// 7. End-to-End Offline Actor Execution & PPE Charge Counting
// =========================================================================

test('executeActor analyzes Shopify + WooCommerce stores, rejects SSRF without charging, and counts PPE accurately', async () => {
    const shopifyHome = `
        <html>
          <head>
            <title>Glow Skincare | Natural Beauty</title>
            <script src="https://cdn.shopify.com/s/files/1/main.js"></script>
            <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
            <script src="https://cdn.judge.me/widget.js"></script>
            <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
            <script>
              Shopify.shop = "glow-skincare.myshopify.com";
              Shopify.theme = {"name":"Impulse"};
              Shopify.currency = {"active":"USD"};
              Shopify.country = "US";
            </script>
          </head>
          <body>
            <a href="https://instagram.com/glowskincare">IG</a>
          </body>
        </html>
    `;
    const shopifyContact = `
        <html><body>
          <p>Contact us at <a href="mailto:hello@glowskincare.example">hello@glowskincare.example</a></p>
          <a href="tel:+1-800-555-0142">Call</a>
        </body></html>
    `;
    const wooHome = `
        <html>
          <head>
            <title>Craft Roasters</title>
            <meta name="generator" content="WooCommerce 9.0" />
            <link rel="stylesheet" href="/wp-content/plugins/woocommerce/style.css" />
            <script src="https://www.googletagmanager.com/gtag/js?id=G-WOO1234"></script>
          </head>
          <body class="woocommerce"><a href="mailto:sales@craftroasters.example">Sales</a></body>
        </html>
    `;

    const mockFetch = async (url) => {
        const u = String(url);
        if (u === 'https://glowskincare.example/' || u === 'https://glowskincare.example') {
            return mockResponse(shopifyHome, { headers: { 'x-shopify-stage': 'production' } });
        }
        if (u.startsWith('https://glowskincare.example/products.json')) {
            return mockResponse({
                products: [
                    {
                        title: 'Vitamin C Serum',
                        handle: 'vitamin-c-serum',
                        vendor: 'Glow',
                        product_type: 'Skincare',
                        tags: ['serum', 'bestseller'],
                        published_at: '2026-11-01T00:00:00Z',
                        variants: [{ price: '42.00', compare_at_price: '54.00', available: true }],
                    },
                    {
                        title: 'Hydrating Cleanser',
                        handle: 'hydrating-cleanser',
                        vendor: 'Glow',
                        product_type: 'Skincare',
                        tags: ['cleanser'],
                        published_at: '2026-10-01T00:00:00Z',
                        variants: [{ price: '28.00', compare_at_price: null, available: true }],
                    },
                ],
            });
        }
        if (u.startsWith('https://glowskincare.example/collections.json')) {
            return mockResponse({ collections: [{ handle: 'all', title: 'All', products_count: 2 }] });
        }
        if (u === 'https://glowskincare.example/meta.json') {
            return mockResponse({ name: 'Glow Skincare', currency: 'USD', country: 'US', published_products_count: 24 });
        }
        if (u === 'https://glowskincare.example/pages/contact') {
            return mockResponse(shopifyContact);
        }
        if (u === 'https://craftroasters.example/' || u === 'https://craftroasters.example') {
            return mockResponse(wooHome);
        }
        if (u.startsWith('https://craftroasters.example/wp-json/wc/store/v1/products?')) {
            return mockResponse([
                {
                    name: 'House Blend',
                    slug: 'house-blend',
                    permalink: 'https://craftroasters.example/product/house-blend/',
                    prices: { price: '1600', regular_price: '1600', currency_code: 'USD', currency_minor_unit: 2 },
                    is_in_stock: true,
                    categories: [{ name: 'Coffee' }],
                    tags: [],
                    variations: [],
                },
            ]);
        }
        if (u.startsWith('https://craftroasters.example/wp-json/wc/store/v1/products/categories')) {
            return mockResponse([{ name: 'Coffee', slug: 'coffee', count: 5 }]);
        }
        return mockResponse('Not Found', { status: 404 });
    };

    const pushed = [];
    const charges = [];
    const kv = {};
    let exitedMsg = null;

    const fakeActorSdk = {
        init: async () => {},
        getInput: async () => ({
            storeUrls: [
                'https://glowskincare.example',
                'https://craftroasters.example',
                'http://169.254.169.254/latest/meta-data/',
            ],
            maxProductsPerStore: 50,
            includeProductsSample: true,
            extractContacts: true,
            concurrency: 2,
        }),
        pushData: async (item) => { pushed.push(item); },
        charge: async (opts) => {
            charges.push(opts);
            return { chargedCount: opts.count, eventChargeLimitReached: false };
        },
        setValue: async (k, v) => { kv[k] = v; },
        exit: async (msg) => { exitedMsg = msg; },
    };

    const { records, summary, billing } = await executeActor({
        actorSdk: fakeActorSdk,
        fetchImpl: mockFetch,
        dnsLookupImpl: PUBLIC_DNS,
        nowImpl: () => Date.parse('2026-12-06T00:00:00Z'),
    });

    assert.equal(records.length, 3);
    assert.equal(pushed.length, 3);
    assert.equal(summary.succeeded, 2);
    assert.equal(summary.blockedSsrf, 1);
    assert.equal(summary.byPlatform.shopify, 1);
    assert.equal(summary.byPlatform.woocommerce, 1);

    // PPE charging: 2 valid stores charged, 1 SSRF-blocked store NOT charged
    assert.equal(charges.length, 2);
    assert.equal(charges[0].eventName, PPE_EVENT_STORE_ANALYZED);
    assert.equal(billing.chargedCount, 2);
    assert.equal(billing.estimatedTotalUsd, Number((2 * PPE_UNIT_PRICE_USD).toFixed(6)));
    assert.ok(kv.OUTPUT);
    assert.ok(exitedMsg.includes('Analyzed 2/3 stores'));

    const shopifyRec = records.find((r) => r.domain === 'glowskincare.example');
    assert.equal(shopifyRec.platform, 'shopify');
    assert.equal(shopifyRec.themeName, 'Impulse');
    assert.equal(shopifyRec.priceMin, 28);
    assert.equal(shopifyRec.priceMax, 42);
    assert.equal(shopifyRec.priceAvg, 35);
    assert.equal(shopifyRec.primaryEmail, 'hello@glowskincare.example');
    assert.ok(shopifyRec.detectedApps.includes('Klaviyo'));
    assert.ok(shopifyRec.detectedApps.includes('Judge.me'));
    assert.ok(shopifyRec.detectedApps.includes('Meta Pixel'));

    const wooRec = records.find((r) => r.domain === 'craftroasters.example');
    assert.equal(wooRec.platform, 'woocommerce');
    assert.equal(wooRec.catalogSource, 'woocommerce_store_api');
    assert.equal(wooRec.priceMedian, 16);
    assert.equal(wooRec.primaryEmail, 'sales@craftroasters.example');

    const blockedRec = records.find((r) => r.status === 'blocked_ssrf');
    assert.ok(blockedRec);
    assert.match(blockedRec.error, /SSRF blocked/i);
});

test('safeChargeEvent falls back cleanly locally when Actor.charge throws or returns 0', async () => {
    const throwingSdk = { charge: async () => { throw new Error('PPE disabled locally'); } };
    const r1 = await safeChargeEvent(throwingSdk, { eventName: PPE_EVENT_STORE_ANALYZED, count: 1 });
    assert.equal(r1.mode, 'local_fallback');
    assert.equal(r1.chargedCount, 1);
    assert.equal(r1.eventChargeLimitReached, false);

    const zeroSdk = { charge: async () => ({ chargedCount: 0, eventChargeLimitReached: false }) };
    const r2 = await safeChargeEvent(zeroSdk, { eventName: PPE_EVENT_STORE_ANALYZED, count: 1 });
    assert.equal(r2.mode, 'local_fallback');
    assert.equal(r2.chargedCount, 1);

    const limitSdk = { charge: async () => ({ chargedCount: 1, eventChargeLimitReached: true }) };
    const r3 = await safeChargeEvent(limitSdk, { eventName: PPE_EVENT_STORE_ANALYZED, count: 1 });
    assert.equal(r3.mode, 'apify_ppe');
    assert.equal(r3.eventChargeLimitReached, true);
});

// =========================================================================
// 8. Apify Actor Manifest & Packaging Compliance
// =========================================================================

test('Apify Store packaging files (.actor/*, Dockerfile, package.json, README) are valid', () => {
    const actorJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/actor.json'), 'utf8'));
    assert.equal(actorJson.actorSpecification, 1);
    assert.equal(actorJson.name, 'shopify-store-intel');
    assert.ok(actorJson.storages?.dataset?.views?.overview);

    const inputSchema = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/input_schema.json'), 'utf8'));
    assert.equal(inputSchema.schemaVersion, 1);
    assert.ok(inputSchema.properties.storeUrls.prefill.length >= 2);
    assert.equal(inputSchema.properties.maxProductsPerStore.default, 100);
    assert.equal(inputSchema.properties.maxProductsPerStore.maximum, 250);
    assert.equal(inputSchema.properties.proxyConfiguration.editor, 'proxy');

    const ppe = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/pay_per_event.json'), 'utf8'));
    assert.equal(ppe.pricingModel, 'PAY_PER_EVENT');
    assert.equal(ppe.events['store-analyzed'].eventPriceUsd, 0.0035);

    const dockerfile = readFileSync(join(ACTOR_DIR, 'Dockerfile'), 'utf8');
    assert.match(dockerfile, /^FROM\s+apify\/actor-node:22/m);
    assert.match(dockerfile, /CMD\s+\["node",\s*"src\/main\.js"\]/);

    assert.equal(existsSync(join(ACTOR_DIR, 'README.md')), true);
    assert.equal(existsSync(join(ACTOR_DIR, 'mcp_tool_schema.json')), true);

    // Ensure analyzeStore returns structured error when homepage and APIs fail
    return analyzeStore('https://offline-store.example', {
        fetchImpl: async () => mockResponse('Service Unavailable', { status: 503 }),
        dnsLookupImpl: PUBLIC_DNS,
        extractContacts: false,
    }).then((rec) => {
        assert.equal(rec.status, 'error');
        assert.equal(rec.productCountSampled, 0);
    });
});
