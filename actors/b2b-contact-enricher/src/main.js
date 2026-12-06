import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { collectTargetInputs, runBatchEnrichment } from './enricher.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const ACTOR_DIR = resolve(__dirname, '..');

const DEFAULT_PPE_PRICE_USD = 0.0025;

export function loadSiteEnrichedPriceUsd(actorDir = ACTOR_DIR) {
    try {
        const raw = JSON.parse(readFileSync(join(actorDir, '.actor', 'pay_per_event.json'), 'utf8'));
        const price = Number(raw?.events?.['site-enriched']?.eventPriceUsd);
        return Number.isFinite(price) && price > 0 ? price : DEFAULT_PPE_PRICE_USD;
    } catch {
        return DEFAULT_PPE_PRICE_USD;
    }
}

export async function safeChargeSiteEnriched(actor, ledger, { count = 1, unitPriceUsd = DEFAULT_PPE_PRICE_USD } = {}) {
    if (count <= 0) {
        return { charged: false, eventChargeLimitReached: false, mode: 'noop' };
    }

    let eventChargeLimitReached = false;
    let mode = 'local-fallback';

    if (actor && typeof actor.charge === 'function') {
        try {
            const result = await actor.charge({ eventName: 'site-enriched', count });
            mode = 'apify-sdk';
            if (result && typeof result.eventChargeLimitReached === 'boolean') {
                eventChargeLimitReached = result.eventChargeLimitReached;
            }
        } catch (err) {
            // Safe local fallback when running outside Apify Cloud PPE billing context
            mode = 'local-fallback';
            log.debug(`Actor.charge fallback triggered locally: ${err?.message || err}`);
        }
    }

    const chargedUsd = Number((count * unitPriceUsd).toFixed(6));
    ledger.chargedCount += count;
    ledger.totalChargedUsd = Number((ledger.totalChargedUsd + chargedUsd).toFixed(6));
    ledger.mode = mode;

    return {
        charged: true,
        eventName: 'site-enriched',
        count,
        unitPriceUsd,
        chargedUsd,
        eventChargeLimitReached,
        mode,
    };
}

export async function runActor({
    actor = Actor,
    inputOverride = null,
    fetchImpl = fetch,
    lookupImpl = undefined,
    dnsImpl = undefined,
    logger = log,
} = {}) {
    const unitPriceUsd = loadSiteEnrichedPriceUsd();
    const ledger = {
        pricingModel: 'PAY_PER_EVENT',
        currency: 'USD',
        eventName: 'site-enriched',
        unitPriceUsd,
        chargedCount: 0,
        totalChargedUsd: 0,
        mode: 'local-fallback',
    };

    await actor.init();

    try {
        const rawInput = inputOverride !== null && inputOverride !== undefined
            ? inputOverride
            : ((await actor.getInput()) || {});

        const targets = collectTargetInputs(rawInput);
        if (targets.length === 0) {
            throw new Error(
                'Input must provide at least one domain or URL in "domains" or "urls" (e.g. {"domains": ["https://stripe.com", "https://linear.app"]}).'
            );
        }

        let proxyConfiguration = null;
        const proxyInput = rawInput.proxyConfiguration;
        const wantsProxy = Boolean(
            proxyInput && (proxyInput.useApifyProxy === true || (Array.isArray(proxyInput.proxyUrls) && proxyInput.proxyUrls.length > 0))
        );
        if (wantsProxy && typeof actor.createProxyConfiguration === 'function') {
            try {
                proxyConfiguration = await actor.createProxyConfiguration(proxyInput);
            } catch (err) {
                logger.warning(`Proxy configuration unavailable, continuing with direct HTTP: ${err?.message || err}`);
            }
        }

        logger.info(`Starting B2B Contact & Tech-Stack Enricher for ${targets.length} target(s).`);

        const { results, summary } = await runBatchEnrichment(rawInput, {
            fetchImpl,
            lookupImpl,
            dnsImpl,
            getProxyUrl: proxyConfiguration ? () => proxyConfiguration.newUrl() : null,
            onSiteEnriched: async (record) => {
                await actor.pushData(record);

                if (record.status === 'enriched') {
                    const chargeResult = await safeChargeSiteEnriched(actor, ledger, {
                        count: 1,
                        unitPriceUsd,
                    });
                    if (chargeResult.eventChargeLimitReached) {
                        logger.warning('Pay-Per-Event charge limit reached; stopping batch cleanly.');
                        return { stop: true };
                    }
                }
                return { stop: false };
            },
        });

        const outputSummary = {
            actor: 'b2b-contact-enricher',
            summary,
            billing: ledger,
            completedAt: new Date().toISOString(),
        };

        if (typeof actor.setValue === 'function') {
            await actor.setValue('OUTPUT', outputSummary);
        }

        const statusMsg = `Enriched ${summary.enrichedCount}/${summary.totalTargets} company websites (${summary.totalEmailsFound} emails, ${summary.totalTechDetections} tech signals).`;
        logger.info(statusMsg);

        await actor.exit(statusMsg);

        return {
            results,
            summary,
            billing: ledger,
        };
    } catch (err) {
        logger.error(`Actor failed: ${err?.message || err}`);
        if (typeof actor.fail === 'function') {
            await actor.fail(err?.message || String(err));
            return null;
        }
        await actor.exit();
        throw err;
    }
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    runActor().catch((err) => {
        console.error('[b2b-contact-enricher] Fatal error:', err?.message || err);
        process.exitCode = 1;
    });
}
