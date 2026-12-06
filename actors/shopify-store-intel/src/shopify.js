import { parsePrice, parseIsoDateOrNull } from './stats.js';

export function decodeBasicEntities(str) {
    return String(str ?? '')
        .replace(/&amp;/gi, '&')
        .replace(/&quot;/gi, '"')
        .replace(/&#39;|&apos;/gi, "'")
        .replace(/&lt;/gi, '<')
        .replace(/&gt;/gi, '>')
        .replace(/&nbsp;/gi, ' ')
        .replace(/&#(\d+);/g, (_, n) => {
            const cp = Number.parseInt(n, 10);
            return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
        })
        .trim();
}

export function detectShopify(html = '', headers = {}) {
    const signals = [];
    const h = headers || {};

    if (h['x-shopify-stage']) signals.push('header:x-shopify-stage');
    if (h['x-shopid']) signals.push('header:x-shopid');
    if (h['x-sorting-hat-shopid']) signals.push('header:x-sorting-hat-shopid');
    if (h['x-shopify-nginx-request-id'] || h['x-shopify-request-id']) signals.push('header:x-shopify-request-id');
    if (h['powered-by'] && /shopify/i.test(h['powered-by'])) signals.push('header:powered-by');
    if (h['set-cookie'] && /_shopify_(y|s|sa_)/i.test(h['set-cookie'])) signals.push('header:shopify-cookie');

    const body = String(html || '');
    if (/Shopify\.shop\s*=/.test(body)) signals.push('html:Shopify.shop');
    if (/Shopify\.theme\s*=/.test(body) || /Shopify\.theme\.name/.test(body)) signals.push('html:Shopify.theme');
    if (/cdn\.shopify\.com/i.test(body)) signals.push('html:cdn.shopify.com');
    if (/shopify-checkout-api-token/i.test(body)) signals.push('html:shopify-checkout-api-token');
    if (/window\.Shopify\b/.test(body)) signals.push('html:window.Shopify');
    if (/\.myshopify\.com/i.test(body)) signals.push('html:myshopify.com');
    if (/shopify-digital-wallet/i.test(body)) signals.push('html:shopify-digital-wallet');

    const isShopify = signals.length >= 1;
    const confidence = signals.length >= 3 ? 'high' : (signals.length >= 1 ? 'medium' : 'low');

    return { isShopify, confidence, signals };
}

export function extractShopifyHtmlMetadata(html = '') {
    const body = String(html || '');

    let myshopifyDomain = null;
    const shopMatch = body.match(/Shopify\.shop\s*=\s*["']([a-z0-9-]+\.myshopify\.com)["']/i)
        || body.match(/["']([a-z0-9-]+\.myshopify\.com)["']/i);
    if (shopMatch) {
        myshopifyDomain = shopMatch[1].toLowerCase();
    }

    let themeName = null;
    const themeObjMatch = body.match(/Shopify\.theme\s*=\s*\{[^}]*?"name"\s*:\s*"([^"\\]{1,120})"/i)
        || body.match(/Shopify\.theme\s*=\s*\{[^}]*?'name'\s*:\s*'([^'\\]{1,120})'/i)
        || body.match(/Shopify\.theme\.name\s*=\s*["']([^"']{1,120})["']/i);
    if (themeObjMatch) {
        themeName = decodeBasicEntities(themeObjMatch[1]);
    }

    let currency = null;
    const currencyMatch = body.match(/Shopify\.currency\s*=\s*\{[^}]*?"active"\s*:\s*"([A-Z]{3})"/i)
        || body.match(/Shopify\.currency\.active\s*=\s*["']([A-Z]{3})["']/i)
        || body.match(/["']currency["']\s*:\s*["']([A-Z]{3})["']/i)
        || body.match(/property=["']og:price:currency["'][^>]+content=["']([A-Z]{3})["']/i)
        || body.match(/content=["']([A-Z]{3})["'][^>]+property=["']og:price:currency["']/i)
        || body.match(/"priceCurrency"\s*:\s*"([A-Z]{3})"/i);
    if (currencyMatch) {
        currency = currencyMatch[1].toUpperCase();
    }

    let country = null;
    const countryMatch = body.match(/Shopify\.country\s*=\s*["']([A-Z]{2})["']/i)
        || body.match(/property=["']og:locale["'][^>]+content=["'][a-z]{2}[_-]([A-Z]{2})["']/i)
        || body.match(/content=["'][a-z]{2}[_-]([A-Z]{2})["'][^>]+property=["']og:locale["']/i);
    if (countryMatch) {
        country = countryMatch[1].toUpperCase();
    }

    return { myshopifyDomain, themeName, currency, country };
}

function normalizeTags(rawTags) {
    if (Array.isArray(rawTags)) {
        return rawTags.map((t) => String(t).trim()).filter(Boolean);
    }
    if (typeof rawTags === 'string') {
        return rawTags.split(',').map((t) => t.trim()).filter(Boolean);
    }
    return [];
}

export function parseShopifyProductsJson(payload, storeOrigin) {
    const rawProducts = Array.isArray(payload?.products) ? payload.products : [];
    const base = String(storeOrigin || '').replace(/\/+$/, '');

    return rawProducts.map((p) => {
        const variants = Array.isArray(p?.variants) ? p.variants : [];
        const variantPrices = [];
        let primaryPrice = null;
        let primaryCompareAt = null;
        let availableVariantCount = 0;
        let knownAvailabilityCount = 0;

        for (const v of variants) {
            const vp = parsePrice(v?.price);
            const vCompare = parsePrice(v?.compare_at_price);
            if (vp !== null) {
                variantPrices.push(vp);
                if (primaryPrice === null || (vp > 0 && (primaryPrice === 0 || vp < primaryPrice))) {
                    primaryPrice = vp;
                    primaryCompareAt = vCompare !== null && vCompare > vp ? vCompare : null;
                }
            }
            if (typeof v?.available === 'boolean') {
                knownAvailabilityCount += 1;
                if (v.available) availableVariantCount += 1;
            }
        }

        const handle = p?.handle ? String(p.handle).trim() : null;
        const url = handle && base ? `${base}/products/${encodeURIComponent(handle)}` : null;
        const firstImage = Array.isArray(p?.images) && p.images[0]?.src ? String(p.images[0].src) : null;

        let available = null;
        if (knownAvailabilityCount > 0) {
            available = availableVariantCount > 0;
        }

        return {
            title: p?.title ? decodeBasicEntities(p.title) : null,
            handle,
            url,
            vendor: p?.vendor ? decodeBasicEntities(p.vendor) : null,
            productType: p?.product_type ? decodeBasicEntities(p.product_type) : null,
            price: primaryPrice,
            compareAtPrice: primaryCompareAt,
            available,
            tags: normalizeTags(p?.tags),
            variantCount: variants.length > 0 ? variants.length : 1,
            availableVariantCount: knownAvailabilityCount > 0 ? availableVariantCount : undefined,
            variantPrices,
            publishedAt: parseIsoDateOrNull(p?.published_at || p?.created_at || p?.updated_at),
            imageUrl: firstImage,
        };
    });
}

export function parseShopifyCollectionsJson(payload, storeOrigin) {
    const rawCols = Array.isArray(payload?.collections) ? payload.collections : [];
    const base = String(storeOrigin || '').replace(/\/+$/, '');

    const collections = rawCols.map((c) => {
        const handle = c?.handle ? String(c.handle).trim() : null;
        return {
            title: c?.title ? decodeBasicEntities(c.title) : null,
            handle,
            productsCount: Number.isFinite(Number(c?.products_count)) ? Number(c.products_count) : null,
            url: handle && base ? `${base}/collections/${encodeURIComponent(handle)}` : null,
        };
    });

    return {
        collectionCount: collections.length,
        collectionsSample: collections.slice(0, 10),
    };
}

export function parseShopifyMetaJson(payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return null;
    }
    return {
        storeName: payload.name ? decodeBasicEntities(payload.name) : null,
        myshopifyDomain: payload.myshopify_domain ? String(payload.myshopify_domain).toLowerCase() : null,
        currency: payload.currency ? String(payload.currency).toUpperCase() : null,
        country: payload.country ? String(payload.country).toUpperCase() : null,
        publishedProductsCount: Number.isFinite(Number(payload.published_products_count))
            ? Number(payload.published_products_count)
            : null,
        publishedCollectionsCount: Number.isFinite(Number(payload.published_collections_count))
            ? Number(payload.published_collections_count)
            : null,
    };
}
