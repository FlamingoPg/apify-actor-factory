import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Actor } from 'apify';
import { runPdfExtractionBatch } from './extractor.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const ACTOR_DIR = resolve(__dirname, '..');

function loadPpeUnitPrice(eventName = 'pdf-extracted') {
    try {
        const ppePath = join(ACTOR_DIR, '.actor', 'pay_per_event.json');
        const ppe = JSON.parse(readFileSync(ppePath, 'utf8'));
        return Number(ppe?.events?.[eventName]?.eventPriceUsd ?? 0.0025);
    } catch {
        return 0.0025;
    }
}

/**
 * Safely charge an Apify Pay-Per-Event (PPE) event with graceful local fallback
 * when running outside Apify Cloud or without PPE environment configuration.
 */
export async function safeChargeEvent(
    actorSdk,
    { eventName = 'pdf-extracted', count = 1 } = {},
    ledger = null
) {
    const unitPriceUsd = loadPpeUnitPrice(eventName);
    let mode = 'apify-ppe';
    let chargedCount = count;
    let eventChargeLimitReached = false;

    if (actorSdk && typeof actorSdk.charge === 'function') {
        try {
            const res = await actorSdk.charge({ eventName, count });
            if (res && typeof res === 'object') {
                if (typeof res.eventChargeLimitReached === 'boolean') {
                    eventChargeLimitReached = res.eventChargeLimitReached;
                }
                if (typeof res.chargedCount === 'number') {
                    // When running locally without PPE pricing configured, Apify SDK may return 0
                    if (res.chargedCount === 0 && !eventChargeLimitReached && process.env.APIFY_IS_AT_HOME !== '1') {
                        mode = 'local-fallback';
                        chargedCount = count;
                    } else {
                        chargedCount = res.chargedCount;
                    }
                }
            }
        } catch {
            // Safe local fallback when running outside Apify PPE billing environment
            mode = 'local-fallback';
            chargedCount = count;
        }
    } else {
        mode = 'local-fallback';
    }

    const chargedUsd = Number((chargedCount * unitPriceUsd).toFixed(6));
    if (ledger) {
        ledger.events.push({
            timestamp: new Date().toISOString(),
            eventName,
            requestedCount: count,
            chargedCount,
            unitPriceUsd,
            chargedUsd,
            mode,
            eventChargeLimitReached,
        });
        ledger.totalChargedCount += chargedCount;
        ledger.totalChargedUsd = Number((ledger.totalChargedUsd + chargedUsd).toFixed(6));
    }

    return {
        eventName,
        requestedCount: count,
        chargedCount,
        unitPriceUsd,
        chargedUsd,
        mode,
        eventChargeLimitReached,
    };
}

export async function runActor({
    actorSdk = Actor,
    inputOverride = null,
    fetchImpl = fetch,
    lookupImpl = undefined,
    exitOnComplete = true,
} = {}) {
    await actorSdk.init();

    const rawInput = inputOverride !== null && inputOverride !== undefined
        ? inputOverride
        : (await actorSdk.getInput()) || {};

    const ppeLedger = {
        pricingModel: 'PAY_PER_EVENT',
        currency: 'USD',
        eventName: 'pdf-extracted',
        unitPriceUsd: loadPpeUnitPrice('pdf-extracted'),
        totalChargedCount: 0,
        totalChargedUsd: 0,
        events: [],
    };

    const { results, summary } = await runPdfExtractionBatch(rawInput, {
        fetchImpl,
        lookupImpl,
        onPdfExtracted: async () => safeChargeEvent(
            actorSdk,
            { eventName: 'pdf-extracted', count: 1 },
            ppeLedger
        ),
        onResult: async (record) => {
            await actorSdk.pushData(record);
        },
    });

    const outputPayload = {
        actor: 'pdf-to-markdown-tables',
        summary,
        billing: ppeLedger,
    };

    if (typeof actorSdk.setValue === 'function') {
        await actorSdk.setValue('OUTPUT', outputPayload);
    }

    if (exitOnComplete && typeof actorSdk.exit === 'function') {
        await actorSdk.exit(
            `Processed ${summary.totalProcessed} PDFs (${summary.succeededCount} succeeded, ${summary.failedCount} failed, ${summary.totalTablesExtracted} tables, ${summary.totalChunksGenerated} RAG chunks).`
        );
    }

    return {
        results,
        summary,
        billing: ppeLedger,
    };
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    runActor().catch(async (err) => {
        console.error('[pdf-to-markdown-tables] Fatal error:', err?.message || err);
        process.exitCode = 1;
        try {
            await Actor.fail(err?.message || 'Fatal Actor error');
        } catch {
            // Ignore secondary failure during exit
        }
    });
}
