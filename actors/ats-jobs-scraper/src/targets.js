import {
    SsrfError,
    assertSafeAtsUrl,
    validateCompanySlug,
    validateWorkdaySite,
    WORKDAY_HOST_REGEX,
} from './security.js';
import { titleCaseSlug } from './extractors.js';

export const SUPPORTED_PLATFORMS = Object.freeze([
    'greenhouse',
    'lever',
    'ashby',
    'smartrecruiters',
    'workday',
]);

const LOCALE_SEGMENT_REGEX = /^[a-z]{2}(?:-[A-Z]{2})?$/;

/**
 * Parse a career URL and auto-detect the ATS platform + normalized target metadata.
 * Throws SsrfError for non-allowlisted hosts, non-HTTPS URLs, IP literals, or traversal.
 */
export function parseAtsUrl(rawUrl, explicitPlatform = 'auto') {
    const expectedPlatform = explicitPlatform && explicitPlatform !== 'auto'
        ? String(explicitPlatform).toLowerCase()
        : null;

    if (expectedPlatform && !SUPPORTED_PLATFORMS.includes(expectedPlatform)) {
        throw new Error(`Unsupported ATS platform "${explicitPlatform}". Supported: ${SUPPORTED_PLATFORMS.join(', ')}`);
    }

    const parsed = assertSafeAtsUrl(rawUrl, expectedPlatform);
    const host = parsed.hostname.toLowerCase();
    const segments = parsed.pathname.split('/').filter(Boolean);

    // 1. Greenhouse
    if (
        host === 'boards.greenhouse.io'
        || host === 'job-boards.greenhouse.io'
        || host === 'job-boards.eu.greenhouse.io'
        || host === 'boards-api.greenhouse.io'
    ) {
        let slug = null;
        if (host === 'boards-api.greenhouse.io') {
            // /v1/boards/{slug}/jobs
            const boardsIdx = segments.indexOf('boards');
            if (boardsIdx !== -1 && segments[boardsIdx + 1]) {
                slug = segments[boardsIdx + 1];
            }
        } else if (segments[0] === 'embed' && segments[1] === 'job_board') {
            slug = parsed.searchParams.get('for');
        } else {
            slug = segments[0];
        }
        const companySlug = validateCompanySlug(slug, 'Greenhouse companySlug');
        return {
            platform: 'greenhouse',
            companySlug,
            companyName: titleCaseSlug(companySlug),
            sourceUrl: parsed.href,
            region: host.includes('.eu.') ? 'eu' : 'us',
        };
    }

    // 2. Lever
    if (
        host === 'jobs.lever.co'
        || host === 'jobs.eu.lever.co'
        || host === 'api.lever.co'
        || host === 'api.eu.lever.co'
    ) {
        let slug = null;
        if (host.startsWith('api.')) {
            // /v0/postings/{slug}
            const postingsIdx = segments.indexOf('postings');
            if (postingsIdx !== -1 && segments[postingsIdx + 1]) {
                slug = segments[postingsIdx + 1];
            }
        } else {
            slug = segments[0];
        }
        const companySlug = validateCompanySlug(slug, 'Lever companySlug');
        return {
            platform: 'lever',
            companySlug,
            companyName: titleCaseSlug(companySlug),
            sourceUrl: parsed.href,
            region: host.includes('.eu.') ? 'eu' : 'us',
        };
    }

    // 3. Ashby
    if (host === 'jobs.ashbyhq.com' || host === 'api.ashbyhq.com') {
        let slug = null;
        if (host === 'api.ashbyhq.com') {
            // /posting-api/job-board/{slug}
            const boardIdx = segments.indexOf('job-board');
            if (boardIdx !== -1 && segments[boardIdx + 1]) {
                slug = segments[boardIdx + 1];
            }
        } else {
            slug = segments[0];
        }
        const companySlug = validateCompanySlug(slug, 'Ashby companySlug');
        return {
            platform: 'ashby',
            companySlug,
            companyName: titleCaseSlug(companySlug),
            sourceUrl: parsed.href,
        };
    }

    // 4. SmartRecruiters
    if (
        host === 'jobs.smartrecruiters.com'
        || host === 'careers.smartrecruiters.com'
        || host === 'api.smartrecruiters.com'
    ) {
        let slug = null;
        if (host === 'api.smartrecruiters.com') {
            // /v1/companies/{slug}/postings
            const compIdx = segments.indexOf('companies');
            if (compIdx !== -1 && segments[compIdx + 1]) {
                slug = segments[compIdx + 1];
            }
        } else {
            slug = segments[0];
        }
        const companySlug = validateCompanySlug(slug, 'SmartRecruiters companySlug');
        return {
            platform: 'smartrecruiters',
            companySlug,
            companyName: titleCaseSlug(companySlug),
            sourceUrl: parsed.href,
        };
    }

    // 5. Workday: https://{tenant}.wd{N}.myworkdayjobs.com/{site} or /{locale}/{site}
    if (WORKDAY_HOST_REGEX.test(host)) {
        const tenant = validateCompanySlug(host.split('.')[0], 'Workday tenant');
        let site = null;
        let locale = null;

        if (segments[0] === 'wday' && segments[1] === 'cxs' && segments[3]) {
            site = segments[3];
        } else if (segments.length >= 2 && LOCALE_SEGMENT_REGEX.test(segments[0])) {
            locale = segments[0];
            site = segments[1];
        } else if (segments.length >= 1) {
            site = segments[0];
        }

        const validatedSite = validateWorkdaySite(site);
        return {
            platform: 'workday',
            companySlug: tenant,
            companyName: titleCaseSlug(tenant),
            workdayHost: host,
            workdayTenant: tenant,
            workdaySite: validatedSite,
            workdayLocale: locale,
            sourceUrl: parsed.href,
        };
    }

    throw new SsrfError(`Could not detect a supported ATS platform from URL "${rawUrl}"`);
}

/**
 * Resolve any target input (string URL or { platform, companySlug, url, companyName })
 * into a validated, normalized target descriptor.
 */
export function resolveTarget(rawTarget) {
    if (typeof rawTarget === 'string') {
        return parseAtsUrl(rawTarget, 'auto');
    }

    if (!rawTarget || typeof rawTarget !== 'object') {
        throw new Error('Each target must be a career URL string or an object { platform, companySlug, url }');
    }

    const rawPlatform = String(rawTarget.platform || 'auto').trim().toLowerCase();
    const customCompanyName = typeof rawTarget.companyName === 'string' && rawTarget.companyName.trim()
        ? rawTarget.companyName.trim()
        : null;

    if (rawTarget.url && typeof rawTarget.url === 'string' && rawTarget.url.trim()) {
        const resolved = parseAtsUrl(rawTarget.url, rawPlatform);
        if (customCompanyName) {
            resolved.companyName = customCompanyName;
        }
        return resolved;
    }

    if (rawPlatform === 'auto') {
        throw new Error('Target with platform "auto" must provide a full career site "url"');
    }

    if (!SUPPORTED_PLATFORMS.includes(rawPlatform)) {
        throw new Error(`Unsupported ATS platform "${rawTarget.platform}". Supported: ${SUPPORTED_PLATFORMS.join(', ')}`);
    }

    if (rawPlatform === 'workday') {
        throw new Error('Workday targets require a full career URL (e.g. https://{tenant}.wd5.myworkdayjobs.com/{site})');
    }

    const slug = validateCompanySlug(rawTarget.companySlug, `${rawPlatform} companySlug`);
    return {
        platform: rawPlatform,
        companySlug: slug,
        companyName: customCompanyName || titleCaseSlug(slug),
        region: rawTarget.region === 'eu' ? 'eu' : 'us',
        sourceUrl: null,
    };
}
