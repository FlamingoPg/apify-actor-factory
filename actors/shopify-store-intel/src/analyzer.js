import {
    SsrfError,
    normalizeStoreUrl,
    safeFetchJson,
    safeFetchText,
} from './ssrf.js';
import {
    decodeBasicEntities,
    detectShopify,
    extractShopifyHtmlMetadata,
    parseShopifyCollectionsJson,
    parseShopifyMetaJson,
    parseShopifyProductsJson,
} from './shopify.js';
import {
    detectWooCommerce,
    parseWooCategoriesJson,
    parseWooHtmlFallback,
    parseWooStoreApiProducts,
} from './woocommerce.js';
import { computeCatalogStats } from './stats.js';
import { computeStoreMaturity, detectAppsAndPixels } from './fingerprints.js';
import {
    SHOPIFY_CONTACT_PATHS,
    WOOCOMMERCE_CONTACT_PATHS,
    mergeContacts,
} from './contacts.js';

function clampInt(val, min, max, fallback) {
    const n = Number.parseInt(String(val ?? ''), 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
}

function extractStoreNameFromHtml(html = '', fallbackDomain = '') {
    const body = String(html || '');
    const ogMatch = body.match(/<meta[^>]+property=["']og:site_name["'][^>]+content=["']([^"']{1,120})["']/i)
        || body.match(/<meta[^>]+content=["']([^"']{1,120})["'][^>]+property=["']og:site_name["']/i);
    if (ogMatch) return decodeBasicEntities(ogMatch[1]);

    const titleMatch = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    if (titleMatch) {
        const cleaned = decodeBasicEntities(titleMatch[1].replace(/\s+/g, ' '));
        if (cleaned) {
            // Trim common tagline separator if very long
            const short = cleaned.split(/\s+[|\-–—]\s+/)[0].trim();
            return (short.length >= 2 ? short : cleaned).slice(0, 100);
        }
    }
    return fallbackDomain || null;
}

function extractCountryFallback(html = '') {
    const body = String(html || '');
    const langMatch = body.match(/<html[^>]+lang=["'][a-z]{2}[_-]([A-Z]{2})["']/i);
    return langMatch ? langMatch[1].toUpperCase() : null;
}

function emptyStoreRecord({ inputUrl, storeUrl = null, domain = null, hostname = null, status, error, analyzedAt }) {
    return {
        inputUrl,
        storeUrl,
        domain,
        hostname,
        storeName: null,
        status,
        error,
        analyzedAt,
        platform: 'unknown',
        platformConfidence: 'low',
        platformSignals: [],
        myshopifyDomain: null,
        themeName: null,
        currency: null,
        country: null,
        catalogSource: 'none',
        publishedProductsCount: null,
        productCountSampled: 0,
        variantCount: 0,
        collectionCount: 0,
        collectionsSample: [],
        priceMin: null,
        priceMedian: null,
        priceMax: null,
        priceAvg: null,
        inStockRatio: null,
        topVendors: [],
        topProductTypes: [],
        newestProductPublishedAt: null,
        productsSample: [],
        detectedApps: [],
        detectedAppDetails: [],
        appsByCategory: {
            emailSms: [],
            subscriptionsReturns: [],
            reviews: [],
            support: [],
            pixelsAnalytics: [],
            buildersMobile: [],
            paymentsBnpl: [],
        },
        appCount: 0,
        pixelCount: 0,
        growthSignals: {
            isCustomDomain: false,
            hasEmailMarketing: false,
            hasSmsMarketing: false,
            hasSubscriptions: false,
            hasReturnsPortal: false,
            hasReviewsApp: false,
            hasHelpdesk: false,
            hasPaidAdPixels: false,
            hasAnalyticsPixels: false,
            hasBnpl: false,
            hasMobileAppBuilder: false,
            hasPageBuilder: false,
        },
        storeMaturityScore: 0,
        estimatedTier: 'starter',
        primaryEmail: null,
        emails: [],
        phones: [],
        socialLinks: {
            instagram: null,
            tiktok: null,
            facebook: null,
            x: null,
            youtube: null,
            pinterest: null,
            linkedin: null,
        },
        contactPagesChecked: [],
    };
}

export async function analyzeStore(rawStoreUrl, options = {}) {
    const {
        maxProductsPerStore = 100,
        includeProductsSample = true,
        productsSampleLimit = 10,
        extractContacts = true,
        requestTimeoutMs = 15000,
        fetchImpl = fetch,
        dnsLookupImpl = null,
        dispatcher = undefined,
        nowImpl = Date.now,
    } = options;

    const analyzedAt = new Date(typeof nowImpl === 'function' ? nowImpl() : Date.now()).toISOString();
    const inputUrl = String(rawStoreUrl ?? '').trim();

    let normalizedUrl;
    try {
        normalizedUrl = normalizeStoreUrl(inputUrl);
    } catch (err) {
        return emptyStoreRecord({
            inputUrl,
            status: 'blocked_ssrf',
            error: err.message,
            analyzedAt,
        });
    }

    const fetchOpts = {
        timeoutMs: requestTimeoutMs,
        fetchImpl,
        dnsLookupImpl,
        dispatcher,
    };

    // 1. Fetch store homepage through SSRF-hardened fetcher
    let homeRes;
    try {
        homeRes = await safeFetchText(normalizedUrl, fetchOpts);
    } catch (err) {
        if (err instanceof SsrfError) {
            return emptyStoreRecord({
                inputUrl,
                status: 'blocked_ssrf',
                error: err.message,
                analyzedAt,
            });
        }
        return emptyStoreRecord({
            inputUrl,
            status: 'error',
            error: err?.message || 'Failed to fetch storefront',
            analyzedAt,
        });
    }

    let finalParsed;
    try {
        finalParsed = new URL(homeRes.finalUrl || normalizedUrl);
    } catch {
        return emptyStoreRecord({
            inputUrl,
            status: 'error',
            error: `Invalid resolved URL: ${homeRes.finalUrl}`,
            analyzedAt,
        });
    }

    const origin = finalParsed.origin;
    const hostname = finalParsed.hostname.toLowerCase();
    const domain = hostname.replace(/^www\./, '');
    const html = homeRes.ok ? homeRes.text : '';
    const headers = homeRes.headers || {};

    // 2. Platform detection from homepage HTML & headers
    const shopifyDetect = detectShopify(html, headers);
    const wooDetect = detectWooCommerce(html, headers);

    let platform = 'unknown';
    let platformConfidence = 'low';
    let platformSignals = [];

    if (shopifyDetect.isShopify && (!wooDetect.isWooCommerce || shopifyDetect.signals.length >= wooDetect.signals.length)) {
        platform = 'shopify';
        platformConfidence = shopifyDetect.confidence;
        platformSignals = [...shopifyDetect.signals];
    } else if (wooDetect.isWooCommerce) {
        platform = 'woocommerce';
        platformConfidence = wooDetect.confidence;
        platformSignals = [...wooDetect.signals];
    }

    // 3. Catalog fetching & platform verification
    const productLimit = clampInt(maxProductsPerStore, 1, 250, 100);
    let products = [];
    let collectionCount = 0;
    let collectionsSample = [];
    let publishedProductsCount = null;
    let catalogSource = 'none';

    const shopifyHtmlMeta = extractShopifyHtmlMetadata(html);
    let myshopifyDomain = shopifyHtmlMeta.myshopifyDomain;
    let themeName = shopifyHtmlMeta.themeName;
    let currency = shopifyHtmlMeta.currency;
    let country = shopifyHtmlMeta.country || extractCountryFallback(html);
    let storeName = extractStoreNameFromHtml(html, domain);

    const runShopifyCatalogFetch = async () => {
        const [prodRes, colRes, metaRes] = await Promise.all([
            safeFetchJson(`${origin}/products.json?limit=${productLimit}`, fetchOpts).catch(() => ({ ok: false, data: null })),
            safeFetchJson(`${origin}/collections.json?limit=50`, fetchOpts).catch(() => ({ ok: false, data: null })),
            safeFetchJson(`${origin}/meta.json`, fetchOpts).catch(() => ({ ok: false, data: null })),
        ]);

        let gotShopifyApi = false;

        if (prodRes.ok && Array.isArray(prodRes.data?.products)) {
            products = parseShopifyProductsJson(prodRes.data, origin);
            catalogSource = 'shopify_products_json';
            gotShopifyApi = true;
            if (!platformSignals.includes('api:/products.json')) {
                platformSignals.push('api:/products.json');
            }
        }

        if (colRes.ok && Array.isArray(colRes.data?.collections)) {
            const parsedCols = parseShopifyCollectionsJson(colRes.data, origin);
            collectionCount = parsedCols.collectionCount;
            collectionsSample = parsedCols.collectionsSample;
            gotShopifyApi = true;
        }

        if (metaRes.ok && metaRes.data && typeof metaRes.data === 'object') {
            const parsedMeta = parseShopifyMetaJson(metaRes.data);
            if (parsedMeta) {
                if (parsedMeta.storeName) storeName = parsedMeta.storeName;
                if (parsedMeta.myshopifyDomain) myshopifyDomain = parsedMeta.myshopifyDomain;
                if (parsedMeta.currency) currency = parsedMeta.currency;
                if (parsedMeta.country) country = parsedMeta.country;
                if (parsedMeta.publishedProductsCount !== null) {
                    publishedProductsCount = parsedMeta.publishedProductsCount;
                }
                if (parsedMeta.publishedCollectionsCount !== null && parsedMeta.publishedCollectionsCount > collectionCount) {
                    collectionCount = parsedMeta.publishedCollectionsCount;
                }
                if (parsedMeta.myshopifyDomain || parsedMeta.publishedProductsCount !== null) {
                    gotShopifyApi = true;
                    if (!platformSignals.includes('api:/meta.json')) {
                        platformSignals.push('api:/meta.json');
                    }
                }
            }
        }

        return gotShopifyApi;
    };

    const runWooCatalogFetch = async () => {
        const perPage = Math.min(50, productLimit);
        const [prodRes, catRes] = await Promise.all([
            safeFetchJson(`${origin}/wp-json/wc/store/v1/products?per_page=${perPage}`, fetchOpts).catch(() => ({ ok: false, data: null })),
            safeFetchJson(`${origin}/wp-json/wc/store/v1/products/categories?per_page=50`, fetchOpts).catch(() => ({ ok: false, data: null })),
        ]);

        let gotWooApi = false;
        if (prodRes.ok && Array.isArray(prodRes.data)) {
            const parsed = parseWooStoreApiProducts(prodRes.data, origin);
            products = parsed.products;
            if (parsed.currency && !currency) currency = parsed.currency;
            catalogSource = 'woocommerce_store_api';
            gotWooApi = true;
            if (!platformSignals.includes('api:/wp-json/wc/store/v1/products')) {
                platformSignals.push('api:/wp-json/wc/store/v1/products');
            }
        }

        if (catRes.ok && Array.isArray(catRes.data)) {
            const parsedCats = parseWooCategoriesJson(catRes.data, origin);
            collectionCount = parsedCats.collectionCount;
            collectionsSample = parsedCats.collectionsSample;
            gotWooApi = true;
        }

        if (products.length === 0 && html) {
            const fallback = parseWooHtmlFallback(html, origin);
            if (fallback.products.length > 0) {
                products = fallback.products.slice(0, productLimit);
                if (fallback.currency && !currency) currency = fallback.currency;
                catalogSource = 'woocommerce_html_fallback';
            }
        }

        return gotWooApi;
    };

    if (platform === 'shopify') {
        await runShopifyCatalogFetch();
        if (products.length === 0 && html) {
            const fallback = parseWooHtmlFallback(html, origin);
            if (fallback.products.length > 0) {
                products = fallback.products.slice(0, productLimit);
                if (fallback.currency && !currency) currency = fallback.currency;
                catalogSource = 'json_ld_fallback';
            }
        }
    } else if (platform === 'woocommerce') {
        await runWooCatalogFetch();
    } else {
        // Uncertain platform (or headless storefront / blocked homepage): probe Shopify API first, then WooCommerce
        const gotShopify = await runShopifyCatalogFetch();
        if (gotShopify) {
            platform = 'shopify';
            platformConfidence = 'high';
        } else {
            const gotWoo = await runWooCatalogFetch();
            if (gotWoo) {
                platform = 'woocommerce';
                platformConfidence = 'high';
            } else if (html) {
                const fallback = parseWooHtmlFallback(html, origin);
                if (fallback.products.length > 0) {
                    products = fallback.products.slice(0, productLimit);
                    if (fallback.currency && !currency) currency = fallback.currency;
                    catalogSource = 'json_ld_fallback';
                }
            }
        }
    }

    // If neither homepage nor any catalog API succeeded, report clean error
    if (!homeRes.ok && products.length === 0 && platform === 'unknown') {
        return emptyStoreRecord({
            inputUrl,
            storeUrl: origin,
            domain,
            hostname,
            status: 'error',
            error: homeRes.error || `Store unreachable (HTTP ${homeRes.status})`,
            analyzedAt,
        });
    }

    // 4. B2B contact & social crawling (optional)
    const contactPagesChecked = [];
    const htmlPages = [];
    if (html) {
        contactPagesChecked.push('/');
        htmlPages.push(html);
    }

    if (extractContacts) {
        const contactPaths = platform === 'woocommerce'
            ? WOOCOMMERCE_CONTACT_PATHS
            : SHOPIFY_CONTACT_PATHS;

        const contactTimeout = Math.min(requestTimeoutMs, 10000);
        const contactResponses = await Promise.all(
            contactPaths.map(async (path) => {
                try {
                    const res = await safeFetchText(`${origin}${path}`, {
                        ...fetchOpts,
                        timeoutMs: contactTimeout,
                        maxBytes: 1_200_000,
                    });
                    return { path, res };
                } catch {
                    return { path, res: null };
                }
            })
        );

        for (const { path, res } of contactResponses) {
            contactPagesChecked.push(path);
            if (res && res.ok && res.text) {
                htmlPages.push(res.text);
            }
        }
    }

    // 5. Contacts, Apps/Pixels, Catalog Stats, and Maturity Scoring
    const contacts = mergeContacts(htmlPages, domain);
    const combinedHtmlForApps = htmlPages.join('\n');
    const appsResult = detectAppsAndPixels(combinedHtmlForApps, headers);

    const catalogStats = computeCatalogStats(products, {
        includeProductsSample,
        productsSampleLimit,
        collectionCount,
    });

    const maturity = computeStoreMaturity({
        domain,
        storeUrl: origin,
        productCountSampled: catalogStats.productCountSampled,
        publishedProductsCount,
        variantCount: catalogStats.variantCount,
        collectionCount: catalogStats.collectionCount,
        appsResult,
        emails: contacts.emails,
        socialLinks: contacts.socialLinks,
    });

    const status = homeRes.ok ? 'ok' : 'partial';

    return {
        inputUrl,
        storeUrl: origin,
        domain,
        hostname,
        storeName,
        status,
        error: homeRes.ok ? null : (homeRes.error || `Homepage HTTP ${homeRes.status} (catalog recovered via API)`),
        analyzedAt,
        platform,
        platformConfidence,
        platformSignals,
        myshopifyDomain,
        themeName,
        currency,
        country,
        catalogSource,
        publishedProductsCount,
        productCountSampled: catalogStats.productCountSampled,
        variantCount: catalogStats.variantCount,
        collectionCount: catalogStats.collectionCount,
        collectionsSample,
        priceMin: catalogStats.priceMin,
        priceMedian: catalogStats.priceMedian,
        priceMax: catalogStats.priceMax,
        priceAvg: catalogStats.priceAvg,
        inStockRatio: catalogStats.inStockRatio,
        topVendors: catalogStats.topVendors,
        topProductTypes: catalogStats.topProductTypes,
        newestProductPublishedAt: catalogStats.newestProductPublishedAt,
        productsSample: catalogStats.productsSample,
        detectedApps: appsResult.detectedApps,
        detectedAppDetails: appsResult.detectedAppDetails,
        appsByCategory: appsResult.appsByCategory,
        appCount: appsResult.appCount,
        pixelCount: appsResult.pixelCount,
        growthSignals: {
            isCustomDomain: maturity.isCustomDomain,
            ...appsResult.growthSignals,
        },
        storeMaturityScore: maturity.storeMaturityScore,
        estimatedTier: maturity.estimatedTier,
        primaryEmail: contacts.primaryEmail,
        emails: contacts.emails,
        phones: contacts.phones,
        socialLinks: contacts.socialLinks,
        contactPagesChecked,
    };
}

export async function analyzeStores(rawInput = {}, options = {}) {
    const storeUrlsRaw = Array.isArray(rawInput.storeUrls) ? rawInput.storeUrls : [];
    const storeUrls = storeUrlsRaw
        .map((u) => String(u ?? '').trim())
        .filter(Boolean)
        .slice(0, 500);

    if (storeUrls.length === 0) {
        throw new Error('Input "storeUrls" must be a non-empty array of store URLs.');
    }

    const maxProductsPerStore = clampInt(rawInput.maxProductsPerStore, 1, 250, 100);
    const includeProductsSample = rawInput.includeProductsSample !== false;
    const productsSampleLimit = clampInt(rawInput.productsSampleLimit, 1, 50, 10);
    const extractContacts = rawInput.extractContacts !== false;
    const concurrency = clampInt(rawInput.concurrency, 1, 20, 5);
    const requestTimeoutMs = clampInt(rawInput.requestTimeoutMs, 2000, 60000, 15000);

    const {
        fetchImpl = fetch,
        dnsLookupImpl = null,
        getDispatcher = null,
        nowImpl = Date.now,
        onStoreAnalyzed = null,
        shouldStop = null,
    } = options;

    const results = new Array(storeUrls.length);
    let nextIndex = 0;
    let stopRequested = false;

    const worker = async () => {
        while (true) {
            if (stopRequested || (typeof shouldStop === 'function' && shouldStop())) {
                return;
            }
            const idx = nextIndex;
            nextIndex += 1;
            if (idx >= storeUrls.length) return;

            const dispatcher = typeof getDispatcher === 'function' ? await getDispatcher() : undefined;
            const record = await analyzeStore(storeUrls[idx], {
                maxProductsPerStore,
                includeProductsSample,
                productsSampleLimit,
                extractContacts,
                requestTimeoutMs,
                fetchImpl,
                dnsLookupImpl,
                dispatcher,
                nowImpl,
            });

            results[idx] = record;

            if (typeof onStoreAnalyzed === 'function') {
                const cbResult = await onStoreAnalyzed(record, idx);
                if (cbResult && cbResult.stop === true) {
                    stopRequested = true;
                }
            }
        }
    };

    const workerCount = Math.min(concurrency, storeUrls.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    const completed = results.filter(Boolean);
    const summary = {
        totalRequested: storeUrls.length,
        totalProcessed: completed.length,
        succeeded: completed.filter((r) => r.status === 'ok' || r.status === 'partial').length,
        blockedSsrf: completed.filter((r) => r.status === 'blocked_ssrf').length,
        failed: completed.filter((r) => r.status === 'error').length,
        byPlatform: {
            shopify: completed.filter((r) => r.platform === 'shopify').length,
            woocommerce: completed.filter((r) => r.platform === 'woocommerce').length,
            unknown: completed.filter((r) => r.platform === 'unknown').length,
        },
        stoppedEarlyForBudgetCap: stopRequested,
    };

    return { records: completed, summary };
}
