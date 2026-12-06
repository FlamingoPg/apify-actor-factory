/**
 * Price distribution math and catalog aggregation utilities.
 */

export function round2(value) {
    if (!Number.isFinite(value)) return null;
    return Math.round(value * 100) / 100;
}

export function round4(value) {
    if (!Number.isFinite(value)) return null;
    return Math.round(value * 10000) / 10000;
}

export function parsePrice(raw) {
    if (raw === null || raw === undefined || raw === '') return null;
    if (typeof raw === 'number') {
        return Number.isFinite(raw) && raw >= 0 ? round2(raw) : null;
    }
    const cleaned = String(raw).replace(/[^0-9.,-]/g, '').trim();
    if (!cleaned) return null;

    // Handle European decimal comma when no dot is present (e.g. "49,99")
    let normalized = cleaned;
    if (cleaned.includes(',') && !cleaned.includes('.')) {
        const parts = cleaned.split(',');
        if (parts.length === 2 && parts[1].length <= 2) {
            normalized = `${parts[0]}.${parts[1]}`;
        } else {
            normalized = cleaned.replace(/,/g, '');
        }
    } else {
        normalized = cleaned.replace(/,/g, '');
    }

    const num = Number.parseFloat(normalized);
    if (!Number.isFinite(num) || num < 0) return null;
    return round2(num);
}

export function computePriceStats(rawPrices = []) {
    const valid = [];
    for (const p of rawPrices) {
        const parsed = typeof p === 'number' ? (Number.isFinite(p) && p >= 0 ? p : null) : parsePrice(p);
        if (parsed !== null) {
            valid.push(parsed);
        }
    }

    if (valid.length === 0) {
        return {
            priceMin: null,
            priceMedian: null,
            priceMax: null,
            priceAvg: null,
        };
    }

    valid.sort((a, b) => a - b);
    const n = valid.length;
    const min = valid[0];
    const max = valid[n - 1];
    const sum = valid.reduce((acc, v) => acc + v, 0);
    const avg = sum / n;
    const mid = Math.floor(n / 2);
    const median = n % 2 === 1 ? valid[mid] : (valid[mid - 1] + valid[mid]) / 2;

    return {
        priceMin: round2(min),
        priceMedian: round2(median),
        priceMax: round2(max),
        priceAvg: round2(avg),
    };
}

function topCounts(map, keyName, limit = 10) {
    return [...map.entries()]
        .filter(([k]) => k && k.trim().length > 0)
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, limit)
        .map(([label, count]) => ({ [keyName]: label, count }));
}

export function parseIsoDateOrNull(raw) {
    if (!raw) return null;
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return null;
    return d.toISOString();
}

/**
 * Aggregate normalized product records into store-level catalog intelligence metrics.
 *
 * Expected normalized product shape:
 * {
 *   title, handle, url, vendor, productType,
 *   price, compareAtPrice, available, tags,
 *   variantCount, availableVariantCount, variantPrices,
 *   publishedAt, imageUrl
 * }
 */
export function computeCatalogStats(products = [], {
    includeProductsSample = true,
    productsSampleLimit = 10,
    collectionCount = 0,
} = {}) {
    const list = Array.isArray(products) ? products : [];

    let variantCount = 0;
    let availabilityNumerator = 0;
    let availabilityDenominator = 0;
    const prices = [];
    const vendorCounts = new Map();
    const typeCounts = new Map();
    let newestMs = null;
    let newestIso = null;

    for (const p of list) {
        const vCount = Number.isFinite(p.variantCount) && p.variantCount > 0 ? p.variantCount : 1;
        variantCount += vCount;

        if (typeof p.price === 'number' && Number.isFinite(p.price) && p.price > 0) {
            prices.push(p.price);
        } else if (Array.isArray(p.variantPrices) && p.variantPrices.length > 0) {
            const positive = p.variantPrices.filter((vp) => typeof vp === 'number' && Number.isFinite(vp) && vp > 0);
            if (positive.length > 0) {
                prices.push(Math.min(...positive));
            }
        }

        if (typeof p.availableVariantCount === 'number' && Number.isFinite(p.variantCount) && p.variantCount > 0) {
            availabilityNumerator += p.availableVariantCount;
            availabilityDenominator += p.variantCount;
        } else if (typeof p.available === 'boolean') {
            availabilityNumerator += p.available ? 1 : 0;
            availabilityDenominator += 1;
        }

        if (p.vendor && String(p.vendor).trim()) {
            const v = String(p.vendor).trim();
            vendorCounts.set(v, (vendorCounts.get(v) || 0) + 1);
        }
        if (p.productType && String(p.productType).trim()) {
            const t = String(p.productType).trim();
            typeCounts.set(t, (typeCounts.get(t) || 0) + 1);
        }

        const iso = parseIsoDateOrNull(p.publishedAt);
        if (iso) {
            const ms = Date.parse(iso);
            if (newestMs === null || ms > newestMs) {
                newestMs = ms;
                newestIso = iso;
            }
        }
    }

    // Fallback: if all product prices were 0 (e.g., freebies), include zeros so stats aren't null
    if (prices.length === 0) {
        for (const p of list) {
            if (typeof p.price === 'number' && Number.isFinite(p.price) && p.price >= 0) {
                prices.push(p.price);
            }
        }
    }

    const priceStats = computePriceStats(prices);
    const inStockRatio = availabilityDenominator > 0
        ? round4(availabilityNumerator / availabilityDenominator)
        : null;

    const sampleLimit = Math.max(0, Math.min(50, Number(productsSampleLimit) || 10));
    const productsSample = includeProductsSample
        ? list.slice(0, sampleLimit).map((p) => ({
            title: p.title || null,
            handle: p.handle || null,
            url: p.url || null,
            vendor: p.vendor || null,
            productType: p.productType || null,
            price: p.price ?? null,
            compareAtPrice: p.compareAtPrice ?? null,
            available: typeof p.available === 'boolean' ? p.available : null,
            tags: Array.isArray(p.tags) ? p.tags.slice(0, 15) : [],
            variantCount: Number.isFinite(p.variantCount) ? p.variantCount : 1,
            publishedAt: parseIsoDateOrNull(p.publishedAt),
            imageUrl: p.imageUrl || null,
        }))
        : [];

    return {
        productCountSampled: list.length,
        variantCount,
        collectionCount: Number.isFinite(collectionCount) ? collectionCount : 0,
        priceMin: priceStats.priceMin,
        priceMedian: priceStats.priceMedian,
        priceMax: priceStats.priceMax,
        priceAvg: priceStats.priceAvg,
        inStockRatio,
        topVendors: topCounts(vendorCounts, 'vendor', 10),
        topProductTypes: topCounts(typeCounts, 'productType', 10),
        newestProductPublishedAt: newestIso,
        productsSample,
    };
}
