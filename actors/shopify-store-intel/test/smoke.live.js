import assert from 'node:assert/strict';
import { analyzeStores } from '../src/analyzer.js';

const LIVE_STORES = [
    'https://allbirds.com',
    'https://www.brooklinen.com',
    'https://www.mvmt.com',
];

async function main() {
    console.log(`[live-smoke] Analyzing ${LIVE_STORES.length} real public Shopify stores...`);
    const started = Date.now();

    const { records, summary } = await analyzeStores({
        storeUrls: LIVE_STORES,
        maxProductsPerStore: 50,
        includeProductsSample: true,
        productsSampleLimit: 5,
        extractContacts: true,
        concurrency: 3,
        requestTimeoutMs: 20000,
    });

    const elapsedMs = Date.now() - started;

    for (const r of records) {
        console.log(JSON.stringify({
            domain: r.domain,
            storeName: r.storeName,
            status: r.status,
            platform: r.platform,
            themeName: r.themeName,
            currency: r.currency,
            country: r.country,
            productCountSampled: r.productCountSampled,
            variantCount: r.variantCount,
            collectionCount: r.collectionCount,
            priceMin: r.priceMin,
            priceMedian: r.priceMedian,
            priceMax: r.priceMax,
            priceAvg: r.priceAvg,
            inStockRatio: r.inStockRatio,
            appCount: r.appCount,
            detectedApps: r.detectedApps,
            storeMaturityScore: r.storeMaturityScore,
            estimatedTier: r.estimatedTier,
            primaryEmail: r.primaryEmail,
            emailsCount: r.emails.length,
            phonesCount: r.phones.length,
            socialCount: Object.values(r.socialLinks).filter(Boolean).length,
            sampleProduct: r.productsSample[0]?.title || null,
            error: r.error,
        }, null, 2));
    }

    console.log(`[live-smoke] Summary (${elapsedMs}ms):`, JSON.stringify(summary));

    assert.equal(summary.failed, 0, 'Expected 0 failed stores');
    assert.equal(summary.blockedSsrf, 0, 'Expected 0 SSRF-blocked stores');
    assert.equal(summary.succeeded, LIVE_STORES.length, 'Expected all live stores to succeed');

    let totalContactsOrSocials = 0;
    let totalApps = 0;

    for (const r of records) {
        assert.equal(r.platform, 'shopify', `${r.domain} should be detected as shopify`);
        assert.ok(r.productCountSampled >= 10, `${r.domain} should return >= 10 sampled products`);
        assert.ok(typeof r.priceMin === 'number' && r.priceMin > 0, `${r.domain} should have valid priceMin`);
        assert.ok(typeof r.priceMedian === 'number' && r.priceMedian >= r.priceMin, `${r.domain} should have valid priceMedian`);
        assert.ok(typeof r.priceMax === 'number' && r.priceMax >= r.priceMedian, `${r.domain} should have valid priceMax`);
        assert.ok(r.productsSample.length >= 1, `${r.domain} should include productsSample`);
        assert.ok(r.storeMaturityScore >= 50, `${r.domain} should have high maturity score`);
        totalApps += r.appCount;
        totalContactsOrSocials += r.emails.length + r.phones.length + Object.values(r.socialLinks).filter(Boolean).length;
    }

    assert.ok(totalApps >= 3, 'Expected real apps/pixels detected across live stores');
    assert.ok(totalContactsOrSocials >= 3, 'Expected real contacts/socials extracted across live stores');

    console.log('[live-smoke] PASS: All live Shopify stores verified with real products, prices, apps/pixels, and contacts!');
}

main().catch((err) => {
    console.error('[live-smoke] FAIL:', err);
    process.exit(1);
});
