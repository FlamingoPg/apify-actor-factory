import { parsePrice, parseIsoDateOrNull, round2 } from './stats.js';
import { decodeBasicEntities } from './shopify.js';

export function detectWooCommerce(html = '', headers = {}) {
    const signals = [];
    const h = headers || {};

    for (const key of Object.keys(h)) {
        if (key.startsWith('x-wc-') || key === 'x-woocommerce') {
            signals.push(`header:${key}`);
        }
    }
    if (h['link'] && /wp-json/i.test(h['link']) && /woocommerce/i.test(String(html || ''))) {
        signals.push('header:wp-json-link');
    }

    const body = String(html || '');
    if (/wp-content\/plugins\/woocommerce/i.test(body)) signals.push('html:wp-content/plugins/woocommerce');
    if (/<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*WooCommerce/i.test(body)) {
        signals.push('html:meta-generator-woocommerce');
    }
    if (/woocommerce_params|wc_add_to_cart_params|wc_cart_fragments_params/i.test(body)) {
        signals.push('html:woocommerce_params');
    }
    if (/class=["'][^"']*\bwoocommerce(-page|-js|-no-js)?\b/i.test(body)) {
        signals.push('html:class-woocommerce');
    }
    if (/wc-blocks|woocommerce-Price-amount/i.test(body)) {
        signals.push('html:wc-blocks');
    }

    const isWooCommerce = signals.length >= 1;
    const confidence = signals.length >= 3 ? 'high' : (signals.length >= 1 ? 'medium' : 'low');

    return { isWooCommerce, confidence, signals };
}

function parseMinorUnitPrice(rawValue, minorUnit = 2) {
    if (rawValue === null || rawValue === undefined || rawValue === '') return null;
    const str = String(rawValue).trim();
    if (!/^-?\d+$/.test(str)) {
        return parsePrice(str);
    }
    const intVal = Number.parseInt(str, 10);
    if (!Number.isFinite(intVal) || intVal < 0) return null;
    const divisor = 10 ** (Number.isFinite(minorUnit) ? minorUnit : 2);
    return round2(intVal / divisor);
}

/**
 * Parse WooCommerce Store API `/wp-json/wc/store/v1/products` response.
 */
export function parseWooStoreApiProducts(payload, storeOrigin) {
    if (!Array.isArray(payload)) {
        return { products: [], currency: null };
    }

    const base = String(storeOrigin || '').replace(/\/+$/, '');
    let detectedCurrency = null;

    const products = payload.map((item) => {
        const pricesObj = item?.prices || {};
        const minorUnit = Number.isFinite(Number(pricesObj.currency_minor_unit))
            ? Number(pricesObj.currency_minor_unit)
            : 2;

        if (!detectedCurrency && pricesObj.currency_code) {
            detectedCurrency = String(pricesObj.currency_code).toUpperCase();
        }

        let price = parseMinorUnitPrice(pricesObj.price, minorUnit);
        if (price === null && pricesObj.price_range?.min_amount !== undefined) {
            price = parseMinorUnitPrice(pricesObj.price_range.min_amount, minorUnit);
        }

        const regularPrice = parseMinorUnitPrice(pricesObj.regular_price, minorUnit);
        const compareAtPrice = regularPrice !== null && price !== null && regularPrice > price
            ? regularPrice
            : null;

        const categories = Array.isArray(item?.categories)
            ? item.categories.map((c) => decodeBasicEntities(c?.name)).filter(Boolean)
            : [];
        const tags = Array.isArray(item?.tags)
            ? item.tags.map((t) => decodeBasicEntities(t?.name)).filter(Boolean)
            : [];
        const brands = Array.isArray(item?.brands)
            ? item.brands.map((b) => decodeBasicEntities(b?.name)).filter(Boolean)
            : [];

        const variations = Array.isArray(item?.variations) ? item.variations : [];
        const handle = item?.slug ? String(item.slug).trim() : null;
        const url = item?.permalink
            ? String(item.permalink)
            : (handle && base ? `${base}/product/${encodeURIComponent(handle)}/` : null);
        const imageUrl = Array.isArray(item?.images) && item.images[0]?.src
            ? String(item.images[0].src)
            : null;

        const available = typeof item?.is_in_stock === 'boolean'
            ? item.is_in_stock
            : (typeof item?.is_purchasable === 'boolean' ? item.is_purchasable : null);

        return {
            title: item?.name ? decodeBasicEntities(item.name) : null,
            handle,
            url,
            vendor: brands[0] || null,
            productType: categories[0] || null,
            price,
            compareAtPrice,
            available,
            tags,
            variantCount: variations.length > 0 ? variations.length : 1,
            variantPrices: price !== null ? [price] : [],
            publishedAt: parseIsoDateOrNull(item?.date_created || item?.date_modified),
            imageUrl,
        };
    });

    return { products, currency: detectedCurrency };
}

export function parseWooCategoriesJson(payload, storeOrigin) {
    if (!Array.isArray(payload)) {
        return { collectionCount: 0, collectionsSample: [] };
    }
    const base = String(storeOrigin || '').replace(/\/+$/, '');
    const categories = payload.map((c) => {
        const handle = c?.slug ? String(c.slug).trim() : null;
        return {
            title: c?.name ? decodeBasicEntities(c.name) : null,
            handle,
            productsCount: Number.isFinite(Number(c?.count)) ? Number(c.count) : null,
            url: c?.permalink || (handle && base ? `${base}/product-category/${encodeURIComponent(handle)}/` : null),
        };
    });

    return {
        collectionCount: categories.length,
        collectionsSample: categories.slice(0, 10),
    };
}

export function extractJsonLdBlocks(html = '') {
    const blocks = [];
    const re = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
    let match;
    while ((match = re.exec(String(html || ''))) !== null) {
        const raw = match[1].trim();
        if (!raw) continue;
        try {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) {
                blocks.push(...parsed);
            } else if (parsed && Array.isArray(parsed['@graph'])) {
                blocks.push(...parsed['@graph']);
            } else if (parsed) {
                blocks.push(parsed);
            }
        } catch {
            // Ignore malformed JSON-LD blocks
        }
    }
    return blocks;
}

function extractProductsFromJsonLd(blocks = [], storeOrigin = '') {
    const products = [];
    let currency = null;

    const visit = (node) => {
        if (!node || typeof node !== 'object') return;
        const typeVal = Array.isArray(node['@type']) ? node['@type'].join(',') : String(node['@type'] || '');

        if (/ItemList/i.test(typeVal) && Array.isArray(node.itemListElement)) {
            for (const el of node.itemListElement) {
                visit(el?.item || el);
            }
            return;
        }

        if (/\bProduct\b/i.test(typeVal)) {
            const offersRaw = node.offers;
            const offers = Array.isArray(offersRaw) ? offersRaw : (offersRaw ? [offersRaw] : []);
            let price = null;
            let available = null;

            for (const offer of offers) {
                if (!offer || typeof offer !== 'object') continue;
                const p = parsePrice(offer.price ?? offer.lowPrice);
                if (p !== null && (price === null || p < price)) {
                    price = p;
                }
                if (!currency && offer.priceCurrency) {
                    currency = String(offer.priceCurrency).toUpperCase();
                }
                if (typeof offer.availability === 'string') {
                    if (/InStock/i.test(offer.availability)) available = true;
                    else if (/OutOfStock|SoldOut/i.test(offer.availability) && available === null) available = false;
                }
            }

            const title = node.name ? decodeBasicEntities(node.name) : null;
            const url = node.url ? new URL(String(node.url), storeOrigin || 'https://example.com').toString() : null;
            const brand = typeof node.brand === 'string'
                ? decodeBasicEntities(node.brand)
                : (node.brand?.name ? decodeBasicEntities(node.brand.name) : null);
            const imageUrl = typeof node.image === 'string'
                ? node.image
                : (Array.isArray(node.image) ? String(node.image[0] || '') : (node.image?.url || null));

            if (title || price !== null) {
                products.push({
                    title,
                    handle: url ? url.replace(/\/+$/, '').split('/').pop() : null,
                    url,
                    vendor: brand,
                    productType: node.category ? decodeBasicEntities(node.category) : null,
                    price,
                    compareAtPrice: null,
                    available,
                    tags: [],
                    variantCount: Math.max(1, offers.length),
                    variantPrices: price !== null ? [price] : [],
                    publishedAt: null,
                    imageUrl: imageUrl || null,
                });
            }
        }
    };

    for (const block of blocks) {
        visit(block);
    }

    return { products, currency };
}

/**
 * Graceful HTML fallback for WooCommerce (or general storefronts) when Store API is unavailable.
 */
export function parseWooHtmlFallback(html = '', storeOrigin = '') {
    const blocks = extractJsonLdBlocks(html);
    const jsonLdRes = extractProductsFromJsonLd(blocks, storeOrigin);
    if (jsonLdRes.products.length > 0) {
        return jsonLdRes;
    }

    const body = String(html || '');
    const products = [];
    let currency = null;

    // Detect currency symbol in WooCommerce price tags
    const symMatch = body.match(/woocommerce-Price-currencySymbol[^>]*>([^<]+)</i);
    if (symMatch) {
        const sym = decodeBasicEntities(symMatch[1]);
        if (sym === '$') currency = 'USD';
        else if (sym === '£') currency = 'GBP';
        else if (sym === '€') currency = 'EUR';
    }

    // Parse WooCommerce product cards <li class="... product ...">...</li>
    const cardRe = /<li[^>]+class=["'][^"']*\bproduct\b[^"']*["'][^>]*>([\s\S]*?)<\/li>/gi;
    let cardMatch;
    while ((cardMatch = cardRe.exec(body)) !== null && products.length < 50) {
        const card = cardMatch[1];
        const titleMatch = card.match(/class=["'][^"']*woocommerce-loop-product__title[^"']*["'][^>]*>([\s\S]*?)<\/h\d>/i)
            || card.match(/<h[23][^>]*>([\s\S]*?)<\/h[23]>/i);
        const title = titleMatch ? decodeBasicEntities(titleMatch[1].replace(/<[^>]+>/g, '')) : null;

        const hrefMatch = card.match(/<a[^>]+href=["']([^"']+)["']/i);
        let url = null;
        if (hrefMatch) {
            try {
                url = new URL(hrefMatch[1], storeOrigin || 'https://example.com').toString();
            } catch {
                url = null;
            }
        }

        const priceMatches = [
            ...card.matchAll(
                /woocommerce-Price-amount[^>]*>(?:<bdi[^>]*>)?(?:<span[^>]*>[^<]*<\/span>|\s)*([0-9][0-9.,]*)/gi
            ),
        ]
            .map((m) => parsePrice(m[1]))
            .filter((p) => p !== null);

        const price = priceMatches.length > 0 ? Math.min(...priceMatches) : null;
        const compareAtPrice = priceMatches.length > 1 && Math.max(...priceMatches) > price
            ? Math.max(...priceMatches)
            : null;
        const available = /outofstock|out-of-stock/i.test(cardMatch[0]) ? false : true;

        if (title || price !== null) {
            products.push({
                title,
                handle: url ? url.replace(/\/+$/, '').split('/').pop() : null,
                url,
                vendor: null,
                productType: null,
                price,
                compareAtPrice,
                available,
                tags: [],
                variantCount: 1,
                variantPrices: price !== null ? [price] : [],
                publishedAt: null,
                imageUrl: null,
            });
        }
    }

    return { products, currency };
}
