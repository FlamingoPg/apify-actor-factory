import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { DEFAULT_INPUT, runAtsJobsScraper } from './scraper.js';

export const PPE_EVENT_NAME = 'job-scraped';
export const PPE_UNIT_PRICE_USD = 0.003;

/**
 * Create a Pay-Per-Event (PPE) charger wrapping Apify SDK v3 `Actor.charge()`
 * with safe fallback when running locally or on non-PPE/free tiers.
 */
export function createPpeCharger({
    actorSdk = Actor,
    eventName = PPE_EVENT_NAME,
    unitPriceUsd = PPE_UNIT_PRICE_USD,
    logger = log,
} = {}) {
    let chargedCount = 0;
    let fallbackUsed = false;
    let fallbackWarned = false;
    let eventChargeLimitReached = false;

    async function chargeJobs(count = 1) {
        const requested = Math.max(0, Math.floor(Number(count) || 0));
        if (requested === 0) {
            return {
                requested: 0,
                charged: 0,
                eventChargeLimitReached,
                fallbackUsed,
            };
        }

        if (typeof actorSdk?.charge === 'function') {
            try {
                const res = await actorSdk.charge({ eventName, count: requested });
                const actualCharged = Number.isFinite(Number(res?.chargedCount))
                    ? Math.max(0, Math.floor(Number(res.chargedCount)))
                    : requested;
                const limitReached = Boolean(res?.eventChargeLimitReached);
                chargedCount += actualCharged;
                if (limitReached) {
                    eventChargeLimitReached = true;
                }
                return {
                    requested,
                    charged: actualCharged,
                    eventChargeLimitReached,
                    fallbackUsed,
                };
            } catch (err) {
                // Safe fallback for local runs, unit tests, or non-PPE/free-tier environments
                fallbackUsed = true;
                if (!fallbackWarned && typeof logger?.info === 'function') {
                    fallbackWarned = true;
                    logger.info(`PPE charge fallback active (local/non-PPE runtime): ${err.message}`);
                }
            }
        } else {
            fallbackUsed = true;
        }

        chargedCount += requested;
        return {
            requested,
            charged: requested,
            eventChargeLimitReached,
            fallbackUsed,
        };
    }

    function getSummary() {
        return {
            pricingModel: 'PAY_PER_EVENT',
            currency: 'USD',
            eventName,
            unitPriceUsd,
            chargedCount,
            totalChargedUsd: Number((chargedCount * unitPriceUsd).toFixed(6)),
            fallbackUsed,
            eventChargeLimitReached,
        };
    }

    return {
        chargeJobs,
        getSummary,
    };
}

/**
 * Execute the Unified ATS Career-Site Jobs Scraper using Apify SDK v3.
 */
export async function executeActor({
    actorSdk = Actor,
    logger = log,
    inputOverride = null,
    fetchImpl = fetch,
    sleepImpl = undefined,
    nowImpl = () => new Date(),
} = {}) {
    await actorSdk.init();

    const rawInput = inputOverride !== null && inputOverride !== undefined
        ? inputOverride
        : ((await actorSdk.getInput()) || DEFAULT_INPUT);

    const charger = createPpeCharger({ actorSdk, logger });

    if (typeof logger?.info === 'function') {
        logger.info('Starting Unified ATS Career-Site Jobs Scraper...');
    }

    const result = await runAtsJobsScraper(rawInput, {
        fetchImpl,
        sleepImpl,
        nowImpl,
        onJob: async (job) => {
            const chargeOutcome = await charger.chargeJobs(1);
            if (chargeOutcome.charged === 0 && chargeOutcome.eventChargeLimitReached) {
                return { skip: true, stop: true };
            }
            await actorSdk.pushData(job);
            if (chargeOutcome.eventChargeLimitReached) {
                return { stop: true };
            }
            return { stop: false };
        },
        onTargetComplete: (stat) => {
            if (typeof logger?.info === 'function') {
                logger.info(
                    `[${stat.platform}] ${stat.companySlug}: fetched=${stat.fetchedCount} matched=${stat.matchedCount} emitted=${stat.emittedCount} (${stat.latencyMs}ms)`
                );
            }
        },
    });

    const billing = charger.getSummary();
    const outputSummary = {
        actor: result.actor,
        scrapedAt: result.scrapedAt,
        summary: result.summary,
        billing,
    };

    if (typeof actorSdk.setValue === 'function') {
        await actorSdk.setValue('OUTPUT', outputSummary);
    }

    const statusMsg = `Scraped ${result.summary.totalJobsEmitted} normalized jobs across ${result.summary.targetsSucceeded}/${result.summary.targetsRequested} ATS targets ($${billing.totalChargedUsd.toFixed(4)} est. PPE).`;

    if (typeof logger?.info === 'function') {
        logger.info(statusMsg);
    }

    await actorSdk.exit({ statusMessage: statusMsg });

    return {
        output: outputSummary,
        jobs: result.jobs,
        billing,
    };
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    executeActor().catch(async (err) => {
        log.error(`[ats-jobs-scraper] Fatal error: ${err.message}`);
        try {
            await Actor.fail(err.message);
        } catch {
            process.exitCode = 1;
        }
    });
}
