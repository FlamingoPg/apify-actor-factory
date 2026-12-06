import { ATS_CONNECTORS } from './connectors.js';
import { matchesJobFilters, normalizeFilters } from './filters.js';
import { SsrfError } from './security.js';
import { resolveTarget } from './targets.js';

export const DEFAULT_INPUT = Object.freeze({
    targets: [
        { platform: 'greenhouse', companySlug: 'stripe' },
        { platform: 'auto', url: 'https://jobs.lever.co/spotify' },
        { platform: 'ashby', companySlug: 'openai' },
    ],
    careerUrls: [],
    keywordInclude: [],
    keywordExclude: [],
    remoteOnly: false,
    locationFilter: '',
    maxJobsPerCompany: 100,
    includeDescription: true,
});

function collectRawTargets(input) {
    const combined = [];
    if (Array.isArray(input.targets)) {
        combined.push(...input.targets);
    }
    if (Array.isArray(input.careerUrls)) {
        combined.push(...input.careerUrls);
    }
    return combined;
}

export function normalizeScraperInput(rawInput = {}) {
    const merged = {
        ...DEFAULT_INPUT,
        ...(rawInput && typeof rawInput === 'object' ? rawInput : {}),
    };

    // If caller explicitly passed careerUrls without specifying targets, do not inject default targets
    if (
        rawInput
        && typeof rawInput === 'object'
        && Array.isArray(rawInput.careerUrls)
        && rawInput.careerUrls.length > 0
        && rawInput.targets === undefined
    ) {
        merged.targets = [];
    }

    const rawTargets = collectRawTargets(merged);
    if (rawTargets.length === 0) {
        throw new Error('Input must provide at least one target in "targets" or "careerUrls".');
    }

    // Fail-fast validation (including SSRF checks) for every target before making any network calls
    const resolvedTargets = rawTargets.map((t) => resolveTarget(t));

    const maxJobsPerCompany = Math.max(
        1,
        Math.min(2000, Math.floor(Number(merged.maxJobsPerCompany) || 100))
    );
    const includeDescription = merged.includeDescription !== false;
    const filters = normalizeFilters(merged);
    const hasActiveFilters = filters.keywordInclude.length > 0
        || filters.keywordExclude.length > 0
        || filters.remoteOnly
        || filters.locationFilter.length > 0;

    return {
        targets: resolvedTargets,
        filters,
        hasActiveFilters,
        maxJobsPerCompany,
        includeDescription,
        timeoutMs: Number(merged.requestTimeoutMs) > 0 ? Number(merged.requestTimeoutMs) : 20000,
        concurrency: Number(merged.concurrency) > 0 ? Number(merged.concurrency) : 5,
    };
}

/**
 * Core multi-ATS scraper orchestrator.
 * Streams normalized job records via `onJob` callback (which may return `{ stop: true }`
 * when a PPE budget cap is hit) and returns full run summary + jobs array.
 */
export async function runAtsJobsScraper(
    rawInput = {},
    {
        fetchImpl = fetch,
        sleepImpl = undefined,
        nowImpl = () => new Date(),
        onJob = null,
        onTargetComplete = null,
    } = {}
) {
    const config = normalizeScraperInput(rawInput);
    const startTime = Date.now();
    const now = nowImpl();
    const scrapedAt = now.toISOString();

    const allJobs = [];
    const targetStats = [];
    const errors = [];
    let stoppedEarly = false;

    for (const target of config.targets) {
        if (stoppedEarly) break;

        const targetStart = Date.now();
        const connector = ATS_CONNECTORS[target.platform];
        if (!connector) {
            errors.push({
                platform: target.platform,
                companySlug: target.companySlug,
                message: `No connector registered for platform "${target.platform}"`,
            });
            continue;
        }

        // For single-request boards (Greenhouse, Lever, Ashby), keep description during filter matching
        // even when includeDescription is false, then strip before emitting so filters & tags stay accurate.
        const keepDescriptionDuringFetch = (
            target.platform === 'greenhouse'
            || target.platform === 'lever'
            || target.platform === 'ashby'
        )
            ? true
            : config.includeDescription;

        let fetchedJobs;
        try {
            fetchedJobs = await connector(target, {
                maxJobsPerCompany: config.maxJobsPerCompany,
                includeDescription: keepDescriptionDuringFetch,
                hasActiveFilters: config.hasActiveFilters,
                timeoutMs: config.timeoutMs,
                concurrency: config.concurrency,
                fetchImpl,
                sleepImpl,
                now,
                scrapedAt,
            });
        } catch (err) {
            // Re-throw SSRF security errors immediately (fail-fast security)
            if (err instanceof SsrfError || err?.code === 'SSRF_BLOCKED') {
                throw err;
            }
            const errRecord = {
                platform: target.platform,
                companySlug: target.companySlug,
                sourceUrl: target.sourceUrl || null,
                message: err.message,
            };
            errors.push(errRecord);
            targetStats.push({
                platform: target.platform,
                companySlug: target.companySlug,
                company: target.companyName,
                fetchedCount: 0,
                matchedCount: 0,
                emittedCount: 0,
                latencyMs: Date.now() - targetStart,
                error: err.message,
            });
            continue;
        }

        const matched = fetchedJobs.filter((job) => matchesJobFilters(job, config.filters));
        const limited = matched.slice(0, config.maxJobsPerCompany);

        let emittedForTarget = 0;
        for (const job of limited) {
            const outputJob = config.includeDescription
                ? job
                : { ...job, descriptionText: null, descriptionMarkdown: null };

            if (typeof onJob === 'function') {
                const hookResult = await onJob(outputJob);
                if (hookResult && hookResult.skip) {
                    stoppedEarly = true;
                    break;
                }
                allJobs.push(outputJob);
                emittedForTarget += 1;
                if (hookResult && hookResult.stop) {
                    stoppedEarly = true;
                    break;
                }
            } else {
                allJobs.push(outputJob);
                emittedForTarget += 1;
            }
        }

        const stat = {
            platform: target.platform,
            companySlug: target.companySlug,
            company: limited[0]?.company || fetchedJobs[0]?.company || target.companyName,
            fetchedCount: fetchedJobs.length,
            matchedCount: matched.length,
            emittedCount: emittedForTarget,
            latencyMs: Date.now() - targetStart,
            error: null,
        };
        targetStats.push(stat);

        if (typeof onTargetComplete === 'function') {
            await onTargetComplete(stat);
        }
    }

    const byPlatform = {};
    for (const job of allJobs) {
        byPlatform[job.atsPlatform] = (byPlatform[job.atsPlatform] || 0) + 1;
    }

    return {
        actor: 'ats-jobs-scraper',
        scrapedAt,
        summary: {
            targetsRequested: config.targets.length,
            targetsSucceeded: targetStats.filter((s) => !s.error).length,
            targetsFailed: errors.length,
            totalJobsEmitted: allJobs.length,
            byPlatform,
            stoppedEarly,
            totalLatencyMs: Date.now() - startTime,
            targetStats,
            errors,
        },
        jobs: allJobs,
    };
}
