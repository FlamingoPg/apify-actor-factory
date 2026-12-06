/**
 * SSRF protection and strict URL / slug validation for official ATS public endpoints.
 *
 * Only HTTPS requests to explicitly allowlisted ATS hostnames are permitted.
 * Private IPs, loopback addresses, link-local metadata endpoints, credentials in URLs,
 * custom ports, path traversal, and untrusted redirect targets are rejected.
 */

export class SsrfError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SsrfError';
        this.code = 'SSRF_BLOCKED';
    }
}

export const ALLOWED_ATS_HOSTS = Object.freeze({
    greenhouse: new Set([
        'boards-api.greenhouse.io',
        'boards.greenhouse.io',
        'job-boards.greenhouse.io',
        'job-boards.eu.greenhouse.io',
    ]),
    lever: new Set([
        'api.lever.co',
        'api.eu.lever.co',
        'jobs.lever.co',
        'jobs.eu.lever.co',
    ]),
    ashby: new Set([
        'api.ashbyhq.com',
        'jobs.ashbyhq.com',
    ]),
    smartrecruiters: new Set([
        'api.smartrecruiters.com',
        'jobs.smartrecruiters.com',
        'careers.smartrecruiters.com',
    ]),
});

export const WORKDAY_HOST_REGEX = /^[a-z0-9][a-z0-9-]{0,62}\.wd\d{1,3}\.myworkdayjobs\.com$/i;
const SLUG_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/;
const WORKDAY_SITE_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/;
const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;

export function isIpOrLocalHostname(hostname) {
    const h = String(hostname || '').trim().toLowerCase();
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
        return true;
    }
    if (h.startsWith('[') || h.includes(':')) {
        // IPv6 literal
        return true;
    }
    if (IPV4_REGEX.test(h)) {
        return true;
    }
    // Reject decimal/hex/octal obfuscated IPs like 2130706433 or 0x7f000001
    if (/^(0x[0-9a-f]+|\d+)$/i.test(h)) {
        return true;
    }
    return false;
}

export function isAllowedAtsHost(hostname, platform = null) {
    const h = String(hostname || '').trim().toLowerCase();
    if (!h || isIpOrLocalHostname(h)) {
        return false;
    }

    if (platform) {
        const p = String(platform).toLowerCase();
        if (p === 'workday') {
            return WORKDAY_HOST_REGEX.test(h);
        }
        const hostSet = ALLOWED_ATS_HOSTS[p];
        return Boolean(hostSet && hostSet.has(h));
    }

    if (WORKDAY_HOST_REGEX.test(h)) {
        return true;
    }
    for (const hostSet of Object.values(ALLOWED_ATS_HOSTS)) {
        if (hostSet.has(h)) {
            return true;
        }
    }
    return false;
}

export function validateCompanySlug(slug, fieldName = 'companySlug') {
    if (typeof slug !== 'string') {
        throw new SsrfError(`${fieldName} must be a non-empty string`);
    }
    const trimmed = slug.trim();
    if (!trimmed) {
        throw new SsrfError(`${fieldName} cannot be empty`);
    }
    if (trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\') || /%[0-9a-f]{2}/i.test(trimmed)) {
        throw new SsrfError(`Invalid ${fieldName}: path traversal or encoded separators are not allowed`);
    }
    if (!SLUG_REGEX.test(trimmed)) {
        throw new SsrfError(`Invalid ${fieldName} "${trimmed}": contains disallowed characters`);
    }
    return trimmed;
}

export function validateWorkdaySite(site) {
    if (typeof site !== 'string' || !site.trim()) {
        throw new SsrfError('Workday site identifier is required');
    }
    const trimmed = site.trim();
    if (trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\') || /%[0-9a-f]{2}/i.test(trimmed)) {
        throw new SsrfError('Invalid Workday site: path traversal is not allowed');
    }
    if (!WORKDAY_SITE_REGEX.test(trimmed)) {
        throw new SsrfError(`Invalid Workday site "${trimmed}"`);
    }
    return trimmed;
}

export function validateWorkdayExternalPath(externalPath) {
    if (typeof externalPath !== 'string' || !externalPath.startsWith('/')) {
        throw new SsrfError('Invalid Workday externalPath: must start with "/"');
    }
    if (externalPath.includes('..') || externalPath.includes('\\') || externalPath.includes('://') || /[\r\n\0]/.test(externalPath)) {
        throw new SsrfError('Invalid Workday externalPath: disallowed path sequence');
    }
    return externalPath;
}

/**
 * Parse and strictly validate a URL against the ATS SSRF allowlist.
 * Returns a normalized URL instance or throws SsrfError.
 */
export function assertSafeAtsUrl(rawUrl, expectedPlatform = null) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
        throw new SsrfError('URL must be a non-empty string');
    }
    const trimmed = rawUrl.trim();
    // Inspect raw string before WHATWG URL normalization collapses dot-segments ("/../")
    let rawDecoded = trimmed;
    try {
        rawDecoded = decodeURIComponent(trimmed);
    } catch {
        rawDecoded = trimmed;
    }
    if (
        /(?:^|[\\/])\.\.(?:[\\/]|$|\?|#)/.test(rawDecoded)
        || rawDecoded.includes('\\')
        || /[\r\n\0]/.test(rawDecoded)
    ) {
        throw new SsrfError(`Blocked suspicious path traversal in URL "${rawUrl}"`);
    }

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new SsrfError(`Malformed URL: "${rawUrl}"`);
    }

    if (parsed.protocol !== 'https:') {
        throw new SsrfError(`Blocked non-HTTPS protocol "${parsed.protocol}" in URL "${rawUrl}"`);
    }
    if (parsed.username || parsed.password) {
        throw new SsrfError('Blocked URL containing embedded credentials');
    }
    if (parsed.port && parsed.port !== '443') {
        throw new SsrfError(`Blocked non-standard port ":${parsed.port}" in URL "${rawUrl}"`);
    }

    const hostname = parsed.hostname.toLowerCase();
    if (isIpOrLocalHostname(hostname)) {
        throw new SsrfError(`Blocked local/IP hostname "${hostname}"`);
    }
    if (!isAllowedAtsHost(hostname, expectedPlatform)) {
        throw new SsrfError(
            expectedPlatform
                ? `Blocked hostname "${hostname}": not an allowlisted ${expectedPlatform} endpoint`
                : `Blocked hostname "${hostname}": not an allowlisted ATS domain`
        );
    }

    const decodedPath = (() => {
        try {
            return decodeURIComponent(parsed.pathname);
        } catch {
            return parsed.pathname;
        }
    })();
    if (decodedPath.includes('..') || decodedPath.includes('\\') || /[\r\n\0]/.test(decodedPath)) {
        throw new SsrfError(`Blocked suspicious path in URL "${rawUrl}"`);
    }

    return parsed;
}
