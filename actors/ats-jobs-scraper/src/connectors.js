import {
    assertSafeAtsUrl,
    validateCompanySlug,
    validateWorkdayExternalPath,
    validateWorkdaySite,
} from './security.js';
import {
    detectRemoteType,
    extractSalary,
    extractTechStackTags,
    htmlToMarkdown,
    htmlToText,
    normalizeEmploymentType,
    normalizeIsoDate,
    titleCaseSlug,
} from './extractors.js';

const DEFAULT_USER_AGENT = 'ApifyAtsJobsScraper/1.0 (+https://apify.com)';
const DEFAULT_TIMEOUT_MS = 20000;
const MAX_REDIRECTS = 3;
const MAX_RETRIES = 2;
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);

function defaultSleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * SSRF-hardened JSON fetcher with redirect host validation, timeouts, and retries.
 */
export async function safeFetchJson(
    url,
    {
        platform = null,
        method = 'GET',
        headers = {},
        body = undefined,
        timeoutMs = DEFAULT_TIMEOUT_MS,
        fetchImpl = fetch,
        sleepImpl = defaultSleep,
    } = {}
) {
    let currentUrl = assertSafeAtsUrl(url, platform).href;

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt += 1) {
        let redirectCount = 0;
        let hopUrl = currentUrl;

        while (true) {
            assertSafeAtsUrl(hopUrl, platform);

            const reqOptions = {
                method,
                redirect: 'manual',
                headers: {
                    'User-Agent': DEFAULT_USER_AGENT,
                    Accept: 'application/json',
                    ...headers,
                },
                ...(body !== undefined ? { body } : {}),
            };
            if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' && timeoutMs > 0) {
                reqOptions.signal = AbortSignal.timeout(timeoutMs);
            }

            let response;
            try {
                response = await fetchImpl(hopUrl, reqOptions);
            } catch (err) {
                if (attempt < MAX_RETRIES) {
                    await sleepImpl(350 * (attempt + 1));
                    break;
                }
                throw new Error(`Network error fetching ${hopUrl}: ${err.message}`);
            }

            // Manually verify redirect target against SSRF allowlist
            if (response.status >= 300 && response.status < 400) {
                const locationHeader = response.headers?.get?.('location');
                if (!locationHeader) {
                    throw new Error(`HTTP ${response.status} redirect without Location header from ${hopUrl}`);
                }
                redirectCount += 1;
                if (redirectCount > MAX_REDIRECTS) {
                    throw new Error(`Too many redirects (${redirectCount}) fetching ${hopUrl}`);
                }
                const nextUrl = new URL(locationHeader, hopUrl).href;
                // Strictly validate redirected URL against the same ATS allowlist
                hopUrl = assertSafeAtsUrl(nextUrl, platform).href;
                continue;
            }

            if (RETRYABLE_STATUSES.has(response.status) && attempt < MAX_RETRIES) {
                const retryAfterRaw = response.headers?.get?.('retry-after');
                const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : NaN;
                const delayMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0 && retryAfterSec <= 10
                    ? retryAfterSec * 1000
                    : 500 * (attempt + 1);
                await sleepImpl(delayMs);
                break;
            }

            if (!response.ok) {
                const errSnippet = await response.text().catch(() => '');
                throw new Error(
                    `HTTP ${response.status} from ${hopUrl}${errSnippet ? `: ${errSnippet.slice(0, 180)}` : ''}`
                );
            }

            const text = await response.text();
            try {
                return JSON.parse(text);
            } catch (err) {
                throw new Error(`Invalid JSON response from ${hopUrl}: ${err.message}`);
            }
        }
    }

    throw new Error(`Exhausted retries fetching ${currentUrl}`);
}

export async function mapWithConcurrency(items, concurrency, workerFn) {
    const limit = Math.max(1, Math.min(Number(concurrency) || 5, items.length || 1));
    const results = new Array(items.length);
    let nextIndex = 0;

    async function runWorker() {
        while (true) {
            const idx = nextIndex;
            nextIndex += 1;
            if (idx >= items.length) return;
            results[idx] = await workerFn(items[idx], idx);
        }
    }

    await Promise.all(Array.from({ length: limit }, () => runWorker()));
    return results;
}

function buildNormalizedJob({
    jobId,
    atsPlatform,
    company,
    title,
    department,
    location,
    remoteType,
    employmentType,
    salary,
    techStackTags,
    postedAt,
    updatedAt,
    applyUrl,
    descriptionText,
    descriptionMarkdown,
    scrapedAt,
    includeDescription = true,
}) {
    return {
        jobId: String(jobId),
        atsPlatform,
        company: company || null,
        title: title || '',
        department: department || null,
        location: location || null,
        remoteType: remoteType || 'unknown',
        employmentType: employmentType || null,
        salaryMin: salary?.salaryMin ?? null,
        salaryMax: salary?.salaryMax ?? null,
        salaryCurrency: salary?.salaryCurrency ?? null,
        salaryRaw: salary?.salaryRaw ?? null,
        techStackTags: Array.isArray(techStackTags) ? techStackTags : [],
        postedAt: postedAt || null,
        updatedAt: updatedAt || null,
        applyUrl: applyUrl || null,
        descriptionText: includeDescription ? (descriptionText || null) : null,
        descriptionMarkdown: includeDescription ? (descriptionMarkdown || null) : null,
        scrapedAt,
    };
}

// ============================================================================
// 1. GREENHOUSE
// ============================================================================

export function normalizeGreenhouseJob(raw, ctx = {}) {
    const now = ctx.now || new Date();
    const scrapedAt = ctx.scrapedAt || now.toISOString();
    const includeDescription = ctx.includeDescription !== false;

    const title = String(raw.title || '').trim();
    const company = String(raw.company_name || ctx.companyName || titleCaseSlug(ctx.companySlug || '')).trim();
    const department = Array.isArray(raw.departments) && raw.departments.length > 0
        ? raw.departments.map((d) => d?.name).filter(Boolean).join(', ') || null
        : null;
    const location = raw.location?.name ? String(raw.location.name).trim() : null;

    const rawHtml = typeof raw.content === 'string' ? raw.content : '';
    const descriptionText = htmlToText(rawHtml);
    const descriptionMarkdown = htmlToMarkdown(rawHtml);

    // Check Greenhouse metadata array for employment type / workplace hints if present
    let metaEmployment = null;
    let metaWorkplace = null;
    if (Array.isArray(raw.metadata)) {
        for (const item of raw.metadata) {
            const name = String(item?.name || '').toLowerCase();
            const val = Array.isArray(item?.value) ? item.value.join(', ') : (item?.value ?? '');
            if (!val) continue;
            if (!metaEmployment && (name.includes('employment') || name.includes('commitment') || name.includes('job type'))) {
                metaEmployment = String(val);
            }
            if (!metaWorkplace && (name.includes('workplace') || name.includes('remote') || name.includes('work style'))) {
                metaWorkplace = String(val);
            }
        }
    }

    const remoteType = detectRemoteType({
        title,
        location,
        workplaceType: metaWorkplace,
        descriptionText,
    });
    const salary = extractSalary({ title, descriptionText });
    const techStackTags = extractTechStackTags(title, descriptionText);

    const jobId = raw.id !== undefined && raw.id !== null
        ? `greenhouse:${ctx.companySlug || 'board'}:${raw.id}`
        : `greenhouse:${ctx.companySlug || 'board'}:${raw.internal_job_id || title}`;

    const applyUrl = raw.absolute_url
        || (ctx.companySlug && raw.id ? `https://boards.greenhouse.io/${ctx.companySlug}/jobs/${raw.id}` : null);

    return buildNormalizedJob({
        jobId,
        atsPlatform: 'greenhouse',
        company,
        title,
        department,
        location,
        remoteType,
        employmentType: normalizeEmploymentType(metaEmployment),
        salary,
        techStackTags,
        postedAt: normalizeIsoDate(raw.first_published || raw.updated_at, now),
        updatedAt: normalizeIsoDate(raw.updated_at || raw.first_published, now),
        applyUrl,
        descriptionText,
        descriptionMarkdown,
        scrapedAt,
        includeDescription,
    });
}

export async function fetchGreenhouseJobs(target, options = {}) {
    const slug = validateCompanySlug(target.companySlug, 'Greenhouse companySlug');
    const url = `https://boards-api.greenhouse.io/v1/boards/${encodeURIComponent(slug)}/jobs?content=true`;
    const payload = await safeFetchJson(url, {
        platform: 'greenhouse',
        timeoutMs: options.timeoutMs,
        fetchImpl: options.fetchImpl,
        sleepImpl: options.sleepImpl,
    });

    const jobs = Array.isArray(payload?.jobs) ? payload.jobs : [];
    const ctx = {
        companySlug: slug,
        companyName: target.companyName || titleCaseSlug(slug),
        now: options.now || new Date(),
        scrapedAt: options.scrapedAt || (options.now || new Date()).toISOString(),
        includeDescription: options.includeDescription !== false,
    };

    return jobs.map((raw) => normalizeGreenhouseJob(raw, ctx));
}

// ============================================================================
// 2. LEVER
// ============================================================================

export function normalizeLeverJob(raw, ctx = {}) {
    const now = ctx.now || new Date();
    const scrapedAt = ctx.scrapedAt || now.toISOString();
    const includeDescription = ctx.includeDescription !== false;

    const title = String(raw.text || raw.title || '').trim();
    const company = String(ctx.companyName || titleCaseSlug(ctx.companySlug || '')).trim();
    const cats = raw.categories || {};
    const department = [cats.department, cats.team]
        .filter((v, idx, arr) => v && arr.indexOf(v) === idx)
        .join(' / ') || null;

    const location = cats.location
        || (Array.isArray(cats.allLocations) && cats.allLocations.length > 0 ? cats.allLocations.join('; ') : null)
        || raw.country
        || null;

    // Assemble complete description from opening + description + structured lists + additional
    const htmlSections = [];
    if (raw.opening) htmlSections.push(raw.opening);
    if (raw.descriptionBody || raw.description) htmlSections.push(raw.descriptionBody || raw.description);
    if (Array.isArray(raw.lists)) {
        for (const list of raw.lists) {
            if (list?.text) htmlSections.push(`<h3>${list.text}</h3>`);
            if (list?.content) htmlSections.push(`<ul>${list.content}</ul>`);
        }
    }
    if (raw.additional) htmlSections.push(raw.additional);

    const combinedHtml = htmlSections.join('\n');
    const descriptionMarkdown = htmlToMarkdown(combinedHtml);
    const descriptionText = combinedHtml
        ? htmlToText(combinedHtml)
        : [raw.openingPlain, raw.descriptionPlain, raw.additionalPlain].filter(Boolean).join('\n\n').trim();

    let structuredSalary = null;
    if (raw.salaryRange && typeof raw.salaryRange === 'object') {
        structuredSalary = {
            min: Number(raw.salaryRange.min) || null,
            max: Number(raw.salaryRange.max) || null,
            currency: raw.salaryRange.currency || null,
            raw: raw.salaryDescriptionPlain || raw.salaryDescription || null,
        };
    }

    const remoteType = detectRemoteType({
        title,
        location,
        workplaceType: raw.workplaceType,
        descriptionText,
    });
    const salary = extractSalary({
        structured: structuredSalary,
        title,
        descriptionText,
    });
    const techStackTags = extractTechStackTags(title, descriptionText);

    const jobId = `lever:${ctx.companySlug || 'board'}:${raw.id || title}`;
    const applyUrl = raw.applyUrl || raw.hostedUrl || null;

    return buildNormalizedJob({
        jobId,
        atsPlatform: 'lever',
        company,
        title,
        department,
        location,
        remoteType,
        employmentType: normalizeEmploymentType(cats.commitment),
        salary,
        techStackTags,
        postedAt: normalizeIsoDate(raw.createdAt, now),
        updatedAt: normalizeIsoDate(raw.updatedAt || raw.createdAt, now),
        applyUrl,
        descriptionText,
        descriptionMarkdown,
        scrapedAt,
        includeDescription,
    });
}

export async function fetchLeverJobs(target, options = {}) {
    const slug = validateCompanySlug(target.companySlug, 'Lever companySlug');
    const host = target.region === 'eu' ? 'api.eu.lever.co' : 'api.lever.co';
    const url = `https://${host}/v0/postings/${encodeURIComponent(slug)}?mode=json`;
    const payload = await safeFetchJson(url, {
        platform: 'lever',
        timeoutMs: options.timeoutMs,
        fetchImpl: options.fetchImpl,
        sleepImpl: options.sleepImpl,
    });

    const jobs = Array.isArray(payload) ? payload : [];
    const ctx = {
        companySlug: slug,
        companyName: target.companyName || titleCaseSlug(slug),
        now: options.now || new Date(),
        scrapedAt: options.scrapedAt || (options.now || new Date()).toISOString(),
        includeDescription: options.includeDescription !== false,
    };

    return jobs.map((raw) => normalizeLeverJob(raw, ctx));
}

// ============================================================================
// 3. ASHBY
// ============================================================================

function parseAshbyCompensation(compensation) {
    if (!compensation || typeof compensation !== 'object') return null;

    const rawSummary = compensation.scrapeableCompensationSalarySummary
        || compensation.compensationTierSummary
        || null;

    // Prefer explicit Salary summaryComponents when available
    const components = Array.isArray(compensation.summaryComponents)
        ? compensation.summaryComponents
        : [];
    const salaryComp = components.find((c) => /salary|base/i.test(String(c?.compensationType || '')))
        || components.find((c) => typeof c?.minValue === 'number' || typeof c?.maxValue === 'number');

    if (salaryComp) {
        return {
            min: typeof salaryComp.minValue === 'number' ? salaryComp.minValue : null,
            max: typeof salaryComp.maxValue === 'number' ? salaryComp.maxValue : null,
            currency: salaryComp.currencyCode || null,
            raw: rawSummary,
        };
    }

    // Check compensationTiers[].components fallback
    if (Array.isArray(compensation.compensationTiers)) {
        for (const tier of compensation.compensationTiers) {
            const tierComps = Array.isArray(tier?.components) ? tier.components : [];
            const match = tierComps.find((c) => /salary|base/i.test(String(c?.compensationType || ''))) || tierComps[0];
            if (match && (typeof match.minValue === 'number' || typeof match.maxValue === 'number')) {
                return {
                    min: typeof match.minValue === 'number' ? match.minValue : null,
                    max: typeof match.maxValue === 'number' ? match.maxValue : null,
                    currency: match.currencyCode || null,
                    raw: rawSummary || tier.tierSummary || null,
                };
            }
        }
    }

    return rawSummary ? { min: null, max: null, currency: null, raw: rawSummary } : null;
}

export function normalizeAshbyJob(raw, ctx = {}) {
    const now = ctx.now || new Date();
    const scrapedAt = ctx.scrapedAt || now.toISOString();
    const includeDescription = ctx.includeDescription !== false;

    const title = String(raw.title || '').trim();
    const company = String(ctx.companyName || titleCaseSlug(ctx.companySlug || '')).trim();
    const department = [raw.department, raw.team]
        .filter((v, idx, arr) => v && arr.indexOf(v) === idx)
        .join(' / ') || null;

    const secondaryLocs = Array.isArray(raw.secondaryLocations)
        ? raw.secondaryLocations.map((l) => (typeof l === 'string' ? l : l?.location)).filter(Boolean)
        : [];
    const locationParts = [raw.location, ...secondaryLocs].filter(Boolean);
    const location = locationParts.length > 0 ? [...new Set(locationParts)].join('; ') : null;

    const rawHtml = typeof raw.descriptionHtml === 'string' ? raw.descriptionHtml : '';
    const descriptionMarkdown = rawHtml ? htmlToMarkdown(rawHtml) : (raw.descriptionPlain || '');
    const descriptionText = typeof raw.descriptionPlain === 'string' && raw.descriptionPlain.trim()
        ? raw.descriptionPlain.trim()
        : htmlToText(rawHtml);

    const remoteType = detectRemoteType({
        title,
        location,
        workplaceType: raw.workplaceType,
        isRemote: typeof raw.isRemote === 'boolean' ? raw.isRemote : null,
        descriptionText,
    });
    const salary = extractSalary({
        structured: parseAshbyCompensation(raw.compensation),
        title,
        descriptionText,
    });
    const techStackTags = extractTechStackTags(title, descriptionText);

    const jobId = `ashby:${ctx.companySlug || 'board'}:${raw.id || title}`;
    const applyUrl = raw.applyUrl || raw.jobUrl || null;

    return buildNormalizedJob({
        jobId,
        atsPlatform: 'ashby',
        company,
        title,
        department,
        location,
        remoteType,
        employmentType: normalizeEmploymentType(raw.employmentType),
        salary,
        techStackTags,
        postedAt: normalizeIsoDate(raw.publishedAt, now),
        updatedAt: normalizeIsoDate(raw.updatedAt || raw.publishedAt, now),
        applyUrl,
        descriptionText,
        descriptionMarkdown,
        scrapedAt,
        includeDescription,
    });
}

export async function fetchAshbyJobs(target, options = {}) {
    const slug = validateCompanySlug(target.companySlug, 'Ashby companySlug');
    const url = `https://api.ashbyhq.com/posting-api/job-board/${encodeURIComponent(slug)}?includeCompensation=true`;
    const payload = await safeFetchJson(url, {
        platform: 'ashby',
        timeoutMs: options.timeoutMs,
        fetchImpl: options.fetchImpl,
        sleepImpl: options.sleepImpl,
    });

    const jobs = Array.isArray(payload?.jobs) ? payload.jobs : [];
    const ctx = {
        companySlug: slug,
        companyName: target.companyName || titleCaseSlug(slug),
        now: options.now || new Date(),
        scrapedAt: options.scrapedAt || (options.now || new Date()).toISOString(),
        includeDescription: options.includeDescription !== false,
    };

    return jobs
        .filter((j) => j && j.isListed !== false)
        .map((raw) => normalizeAshbyJob(raw, ctx));
}

// ============================================================================
// 4. SMARTRECRUITERS
// ============================================================================

function formatSmartRecruitersLocation(loc) {
    if (!loc || typeof loc !== 'object') return null;
    const parts = [loc.city, loc.region, loc.country ? loc.country.toUpperCase() : null]
        .map((p) => (typeof p === 'string' ? p.trim() : ''))
        .filter(Boolean);
    if (parts.length > 0) return parts.join(', ');
    if (typeof loc.fullLocation === 'string' && loc.fullLocation.trim()) {
        return loc.fullLocation.replace(/,\s*,/g, ',').replace(/\s+/g, ' ').trim();
    }
    return null;
}

export function normalizeSmartRecruitersJob(raw, detail = null, ctx = {}) {
    const now = ctx.now || new Date();
    const scrapedAt = ctx.scrapedAt || now.toISOString();
    const includeDescription = ctx.includeDescription !== false;
    const merged = detail ? { ...raw, ...detail } : raw;

    const title = String(merged.name || merged.title || '').trim();
    const company = String(merged.company?.name || ctx.companyName || titleCaseSlug(ctx.companySlug || '')).trim();
    const department = merged.department?.label
        || merged.function?.label
        || merged.industry?.label
        || null;
    const location = formatSmartRecruitersLocation(merged.location);

    const sections = merged.jobAd?.sections || {};
    const htmlBlocks = [];
    for (const key of ['companyDescription', 'jobDescription', 'qualifications', 'additionalInformation']) {
        const sec = sections[key];
        if (sec?.text) {
            if (sec.title) htmlBlocks.push(`<h3>${sec.title}</h3>`);
            htmlBlocks.push(sec.text);
        }
    }
    const combinedHtml = htmlBlocks.join('\n');
    const descriptionText = htmlToText(combinedHtml);
    const descriptionMarkdown = htmlToMarkdown(combinedHtml);

    const remoteType = detectRemoteType({
        title,
        location,
        isRemote: typeof merged.location?.remote === 'boolean' ? merged.location.remote : null,
        isHybrid: typeof merged.location?.hybrid === 'boolean' ? merged.location.hybrid : null,
        descriptionText,
    });
    const salary = extractSalary({ title, descriptionText });
    const techStackTags = extractTechStackTags(title, descriptionText);

    const slug = ctx.companySlug || merged.company?.identifier || 'board';
    const rawId = merged.id || merged.uuid || title;
    const jobId = `smartrecruiters:${slug}:${rawId}`;
    const applyUrl = merged.applyUrl
        || merged.postingUrl
        || (merged.id ? `https://jobs.smartrecruiters.com/${encodeURIComponent(slug)}/${encodeURIComponent(String(merged.id))}` : null);

    return buildNormalizedJob({
        jobId,
        atsPlatform: 'smartrecruiters',
        company,
        title,
        department,
        location,
        remoteType,
        employmentType: normalizeEmploymentType(merged.typeOfEmployment?.label),
        salary,
        techStackTags,
        postedAt: normalizeIsoDate(merged.releasedDate, now),
        updatedAt: normalizeIsoDate(merged.updatedDate || merged.releasedDate, now),
        applyUrl,
        descriptionText,
        descriptionMarkdown,
        scrapedAt,
        includeDescription,
    });
}

export async function fetchSmartRecruitersJobs(target, options = {}) {
    const slug = validateCompanySlug(target.companySlug, 'SmartRecruiters companySlug');
    const maxJobs = Math.max(1, Number(options.maxJobsPerCompany) || 100);
    const includeDescription = options.includeDescription !== false;
    const hasFilters = Boolean(options.hasActiveFilters);
    // When filters are active we fetch a reasonable candidate window (up to 3x maxJobs, capped at 500)
    const fetchCap = hasFilters ? Math.min(Math.max(maxJobs * 3, 100), 500) : maxJobs;

    const rawPostings = [];
    let offset = 0;
    const pageLimit = Math.min(100, fetchCap);

    while (rawPostings.length < fetchCap) {
        const url = `https://api.smartrecruiters.com/v1/companies/${encodeURIComponent(slug)}/postings?limit=${pageLimit}&offset=${offset}`;
        const page = await safeFetchJson(url, {
            platform: 'smartrecruiters',
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
            sleepImpl: options.sleepImpl,
        });

        const content = Array.isArray(page?.content) ? page.content : [];
        if (content.length === 0) break;

        rawPostings.push(...content);
        offset += content.length;

        const totalFound = Number(page?.totalFound);
        if (Number.isFinite(totalFound) && offset >= totalFound) break;
        if (content.length < pageLimit) break;
    }

    const candidates = rawPostings.slice(0, fetchCap);
    const ctx = {
        companySlug: slug,
        companyName: target.companyName || titleCaseSlug(slug),
        now: options.now || new Date(),
        scrapedAt: options.scrapedAt || (options.now || new Date()).toISOString(),
        includeDescription,
    };

    if (!includeDescription) {
        return candidates.map((raw) => normalizeSmartRecruitersJob(raw, null, ctx));
    }

    // Fetch detail payloads with bounded concurrency for full descriptions & applyUrl
    const concurrency = Math.max(1, Math.min(Number(options.concurrency) || 5, 10));
    const details = await mapWithConcurrency(candidates, concurrency, async (raw) => {
        if (!raw?.id) return null;
        const detailUrl = `https://api.smartrecruiters.com/v1/companies/${encodeURIComponent(slug)}/postings/${encodeURIComponent(String(raw.id))}`;
        try {
            return await safeFetchJson(detailUrl, {
                platform: 'smartrecruiters',
                timeoutMs: options.timeoutMs,
                fetchImpl: options.fetchImpl,
                sleepImpl: options.sleepImpl,
            });
        } catch {
            return null;
        }
    });

    return candidates.map((raw, idx) => normalizeSmartRecruitersJob(raw, details[idx], ctx));
}

// ============================================================================
// 5. WORKDAY
// ============================================================================

export function normalizeWorkdayJob(raw, detail = null, ctx = {}) {
    const now = ctx.now || new Date();
    const scrapedAt = ctx.scrapedAt || now.toISOString();
    const includeDescription = ctx.includeDescription !== false;
    const info = detail?.jobPostingInfo || detail || {};

    const title = String(info.title || raw.title || '').trim();
    const company = String(ctx.companyName || titleCaseSlug(ctx.workdayTenant || ctx.companySlug || '')).trim();
    const location = info.location
        || raw.locationsText
        || info.jobRequisitionLocation?.descriptor
        || null;
    const department = info.jobCategory
        || info.supervisoryOrganization
        || (Array.isArray(raw.bulletFields) && raw.bulletFields.length > 1 ? raw.bulletFields[1] : null)
        || null;

    const rawHtml = typeof info.jobDescription === 'string' ? info.jobDescription : '';
    const descriptionText = htmlToText(rawHtml);
    const descriptionMarkdown = htmlToMarkdown(rawHtml);

    const remoteType = detectRemoteType({
        title,
        location,
        workplaceType: info.remoteType || raw.remoteType || '',
        descriptionText,
    });
    const salary = extractSalary({ title, descriptionText });
    const techStackTags = extractTechStackTags(title, descriptionText);

    const reqId = info.jobReqId
        || info.id
        || (Array.isArray(raw.bulletFields) ? raw.bulletFields[0] : null)
        || raw.externalPath
        || title;
    const tenant = ctx.workdayTenant || ctx.companySlug || 'workday';
    const jobId = `workday:${tenant}:${reqId}`;

    let applyUrl = info.externalUrl || null;
    if (!applyUrl && ctx.workdayHost && ctx.workdaySite && raw.externalPath) {
        const localePrefix = ctx.workdayLocale ? `/${ctx.workdayLocale}` : '';
        applyUrl = `https://${ctx.workdayHost}${localePrefix}/${ctx.workdaySite}${raw.externalPath}`;
    }

    const postedAt = normalizeIsoDate(info.startDate || raw.postedOn, now);
    const updatedAt = normalizeIsoDate(info.startDate || raw.postedOn, now);

    return buildNormalizedJob({
        jobId,
        atsPlatform: 'workday',
        company,
        title,
        department,
        location,
        remoteType,
        employmentType: normalizeEmploymentType(info.timeType),
        salary,
        techStackTags,
        postedAt,
        updatedAt,
        applyUrl,
        descriptionText,
        descriptionMarkdown,
        scrapedAt,
        includeDescription,
    });
}

export async function fetchWorkdayJobs(target, options = {}) {
    const tenant = validateCompanySlug(target.workdayTenant || target.companySlug, 'Workday tenant');
    const site = validateWorkdaySite(target.workdaySite);
    const host = target.workdayHost;
    if (!host) {
        throw new Error('Workday target requires workdayHost');
    }

    const listUrl = `https://${host}/wday/cxs/${encodeURIComponent(tenant)}/${encodeURIComponent(site)}/jobs`;
    assertSafeAtsUrl(listUrl, 'workday');

    const maxJobs = Math.max(1, Number(options.maxJobsPerCompany) || 100);
    const includeDescription = options.includeDescription !== false;
    const hasFilters = Boolean(options.hasActiveFilters);
    const fetchCap = hasFilters ? Math.min(Math.max(maxJobs * 3, 60), 300) : maxJobs;

    const rawPostings = [];
    let offset = 0;
    const pageLimit = 20; // Workday CXS enforces limit <= 20 on many tenants
    let totalReported = null;

    while (rawPostings.length < fetchCap) {
        const remaining = fetchCap - rawPostings.length;
        const limit = Math.min(pageLimit, remaining);
        const page = await safeFetchJson(listUrl, {
            platform: 'workday',
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                appliedFacets: {},
                limit,
                offset,
                searchText: '',
            }),
            timeoutMs: options.timeoutMs,
            fetchImpl: options.fetchImpl,
            sleepImpl: options.sleepImpl,
        });

        if (totalReported === null && Number.isFinite(Number(page?.total))) {
            totalReported = Number(page.total);
        }

        const postings = Array.isArray(page?.jobPostings) ? page.jobPostings : [];
        if (postings.length === 0) break;

        rawPostings.push(...postings);
        offset += postings.length;

        if (totalReported !== null && offset >= totalReported) break;
        if (postings.length < limit) break;
    }

    const candidates = rawPostings.slice(0, fetchCap);
    const ctx = {
        companySlug: tenant,
        companyName: target.companyName || titleCaseSlug(tenant),
        workdayHost: host,
        workdayTenant: tenant,
        workdaySite: site,
        workdayLocale: target.workdayLocale || null,
        now: options.now || new Date(),
        scrapedAt: options.scrapedAt || (options.now || new Date()).toISOString(),
        includeDescription,
    };

    if (!includeDescription) {
        return candidates.map((raw) => normalizeWorkdayJob(raw, null, ctx));
    }

    const concurrency = Math.max(1, Math.min(Number(options.concurrency) || 5, 10));
    const details = await mapWithConcurrency(candidates, concurrency, async (raw) => {
        if (!raw?.externalPath) return null;
        try {
            const safePath = validateWorkdayExternalPath(raw.externalPath);
            const detailUrl = `https://${host}/wday/cxs/${encodeURIComponent(tenant)}/${encodeURIComponent(site)}${safePath}`;
            return await safeFetchJson(detailUrl, {
                platform: 'workday',
                timeoutMs: options.timeoutMs,
                fetchImpl: options.fetchImpl,
                sleepImpl: options.sleepImpl,
            });
        } catch {
            return null;
        }
    });

    return candidates.map((raw, idx) => normalizeWorkdayJob(raw, details[idx], ctx));
}

export const ATS_CONNECTORS = Object.freeze({
    greenhouse: fetchGreenhouseJobs,
    lever: fetchLeverJobs,
    ashby: fetchAshbyJobs,
    smartrecruiters: fetchSmartRecruitersJobs,
    workday: fetchWorkdayJobs,
});
