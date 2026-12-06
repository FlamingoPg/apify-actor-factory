import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Actor } from 'apify';
import { analyzeStores } from './analyzer.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const ACTOR_DIR = resolve(__dirname, '..');
export const PPE_EVENT_STORE_ANALYZED = 'store-analyzed';
export const PPE_UNIT_PRICE_USD = 0.0035;

export const DEFAULT_INPUT = {
    storeUrls: [
        'https://allbirds.com',
        'https://www.brooklinen.com',
        'https://www.mvmt.com',
    ],
    maxProductsPerStore: 100,
    includeProductsSample: true,
    productsSampleLimit: 10,
    extractContacts: true,
    concurrency: 5,
    requestTimeoutMs: 15000,
};

function parseCliInput(argv = process.argv.slice(2)) {
    for (let i = 0; i < argv.length; i += 1) {
        if (argv[i] === '--input-json' && argv[i + 1]) {
            return JSON.parse(argv[i + 1]);
        }
        if (argv[i] === '--input' && argv[i + 1]) {
            return JSON.parse(readFileSync(resolve(argv[i + 1]), 'utf8'));
        }
    }
    return null;
}

/**
 * Safely charge an Apify Pay-Per-Event (PPE) event with automatic local fallback
 * when running outside Apify Cloud or without active PPE monetization config.
 */
export async function safeChargeEvent(actorSdk, { eventName = PPE_EVENT_STORE_ANALYZED, count = 1 } = {}) {
    if (!actorSdk || typeof actorSdk.charge !== 'function') {
        return {
            eventName,
            chargedCount: count,
            mode: 'local_fallback',
            eventChargeLimitReached: false,
        };
    }

    try {
        const res = await actorSdk.charge({ eventName, count });
        const chargedCount = typeof res?.chargedCount === 'number' ? res.chargedCount : count;
        const limitReached = Boolean(res?.eventChargeLimitReached);
        return {
            eventName,
            chargedCount: chargedCount > 0 ? chargedCount : count,
            sdkChargedCount: chargedCount,
            mode: chargedCount > 0 ? 'apify_ppe' : 'local_fallback',
            eventChargeLimitReached: limitReached,
        };
    } catch {
        return {
            eventName,
            chargedCount: count,
            mode: 'local_fallback',
            eventChargeLimitReached: false,
        };
    }
}

async function createOptionalProxyDispatcherFactory(actorSdk, proxyConfigurationInput) {
    if (!proxyConfigurationInput || typeof proxyConfigurationInput !== 'object') {
        return null;
    }
    const wantsProxy = Boolean(
        proxyConfigurationInput.useApifyProxy
        || (Array.isArray(proxyConfigurationInput.proxyUrls) && proxyConfigurationInput.proxyUrls.length > 0)
    );
    if (!wantsProxy || typeof actorSdk?.createProxyConfiguration !== 'function') {
        return null;
    }

    try {
        const proxyConfig = await actorSdk.createProxyConfiguration(proxyConfigurationInput);
        if (!proxyConfig || typeof proxyConfig.newUrl !== 'function') return null;

        let ProxyAgentCtor = null;
        try {
            const undici = await import('undici');
            ProxyAgentCtor = undici.ProxyAgent || null;
        } catch {
            ProxyAgentCtor = null;
        }
        if (!ProxyAgentCtor) return null;

        return async () => {
            const proxyUrl = await proxyConfig.newUrl();
            return proxyUrl ? new ProxyAgentCtor(proxyUrl) : undefined;
        };
    } catch {
        return null;
    }
}

export async function executeActor({
    actorSdk = Actor,
    inputOverride = null,
    fetchImpl = fetch,
    dnsLookupImpl = null,
    nowImpl = Date.now,
    exitOnFinish = true,
} = {}) {
    await actorSdk.init();

    const sdkInput = inputOverride ?? (await actorSdk.getInput()) ?? parseCliInput() ?? {};
    const mergedInput = {
        ...DEFAULT_INPUT,
        ...(sdkInput && typeof sdkInput === 'object' ? sdkInput : {}),
    };

    const getDispatcher = await createOptionalProxyDispatcherFactory(actorSdk, mergedInput.proxyConfiguration);

    let chargedStores = 0;
    let chargeLimitReached = false;
    const chargeModes = new Set();

    const { records, summary } = await analyzeStores(mergedInput, {
        fetchImpl,
        dnsLookupImpl,
        getDispatcher,
        nowImpl,
        shouldStop: () => chargeLimitReached,
        onStoreAnalyzed: async (record) => {
            await actorSdk.pushData(record);

            if (record.status === 'ok' || record.status === 'partial') {
                const chargeResult = await safeChargeEvent(actorSdk, {
                    eventName: PPE_EVENT_STORE_ANALYZED,
                    count: 1,
                });
                chargedStores += chargeResult.chargedCount;
                chargeModes.add(chargeResult.mode);
                if (chargeResult.eventChargeLimitReached) {
                    chargeLimitReached = true;
                    return { stop: true };
                }
            }
            return { stop: false };
        },
    });

    const billing = {
        pricingModel: 'PAY_PER_EVENT',
        eventName: PPE_EVENT_STORE_ANALYZED,
        unitPriceUsd: PPE_UNIT_PRICE_USD,
        chargedCount: chargedStores,
        estimatedTotalUsd: Number((chargedStores * PPE_UNIT_PRICE_USD).toFixed(6)),
        chargeModes: [...chargeModes],
        eventChargeLimitReached: chargeLimitReached,
    };

    const outputPayload = {
        actor: 'shopify-store-intel',
        summary,
        billing,
    };

    if (typeof actorSdk.setValue === 'function') {
        await actorSdk.setValue('OUTPUT', outputPayload);
    }

    if (exitOnFinish && typeof actorSdk.exit === 'function') {
        await actorSdk.exit(
            `Analyzed ${summary.succeeded}/${summary.totalRequested} stores `
            + `(Shopify: ${summary.byPlatform.shopify}, WooCommerce: ${summary.byPlatform.woocommerce}, `
            + `SSRF blocked: ${summary.blockedSsrf}).`
        );
    }

    return { records, summary, billing };
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    executeActor().catch(async (err) => {
        console.error('[shopify-store-intel] Fatal error:', err?.message || err);
        try {
            await Actor.fail(err?.message || 'Fatal error');
        } catch {
            process.exitCode = 1;
        }
    });
}
