import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export class SsrfError extends Error {
    constructor(message, code = 'SSRF_BLOCKED') {
        super(message);
        this.name = 'SsrfError';
        this.code = code;
    }
}

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'metadata.azure.internal',
    'instance-data',
    'instance-data.ec2.internal',
]);

const BLOCKED_SUFFIXES = [
    '.localhost',
    '.local',
    '.internal',
    '.localdomain',
    '.home.arpa',
];

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export function parseIpv4ToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const n = Number(part);
        if (n < 0 || n > 255) return null;
        value = (value * 256) + n;
    }
    return value >>> 0;
}

export function isPrivateIpv4(ip) {
    const num = parseIpv4ToInt(ip);
    if (num === null) return true; // Fail closed on malformed IP

    const a = (num >>> 24) & 255;
    const b = (num >>> 16) & 255;
    const c = (num >>> 8) & 255;

    // 0.0.0.0/8 (Current network / unspecified)
    if (a === 0) return true;
    // 10.0.0.0/8 (RFC 1918 private)
    if (a === 10) return true;
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 (Loopback)
    if (a === 127) return true;
    // 169.254.0.0/16 (Link-local & cloud metadata 169.254.169.254)
    if (a === 169 && b === 254) return true;
    // 172.16.0.0/12 (RFC 1918 private)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.0.0.0/24 (IETF protocol assignments)
    if (a === 192 && b === 0 && c === 0) return true;
    // 192.0.2.0/24 (TEST-NET-1)
    if (a === 192 && b === 0 && c === 2) return true;
    // 192.168.0.0/16 (RFC 1918 private)
    if (a === 192 && b === 168) return true;
    // 198.18.0.0/15 (Benchmarking)
    if (a === 198 && (b === 18 || b === 19)) return true;
    // 198.51.100.0/24 (TEST-NET-2)
    if (a === 198 && b === 51 && c === 100) return true;
    // 203.0.113.0/24 (TEST-NET-3)
    if (a === 203 && b === 0 && c === 113) return true;
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast 255.255.255.255)
    if (a >= 224) return true;

    return false;
}

function expandIpv6(rawIp) {
    const cleaned = rawIp.toLowerCase().replace(/^\[|\]$/g, '');
    if (cleaned.includes('%')) return null; // Reject zone IDs

    // Handle embedded IPv4 tail (e.g., ::ffff:127.0.0.1)
    let normalized = cleaned;
    const lastColon = cleaned.lastIndexOf(':');
    if (lastColon !== -1 && cleaned.slice(lastColon + 1).includes('.')) {
        const ipv4Part = cleaned.slice(lastColon + 1);
        const ipv4Num = parseIpv4ToInt(ipv4Part);
        if (ipv4Num === null) return null;
        const hi = ((ipv4Num >>> 16) & 0xffff).toString(16);
        const lo = (ipv4Num & 0xffff).toString(16);
        normalized = `${cleaned.slice(0, lastColon)}:${hi}:${lo}`;
    }

    const halves = normalized.split('::');
    if (halves.length > 2) return null;

    const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];

    let groups;
    if (halves.length === 2) {
        const missing = 8 - (left.length + right.length);
        if (missing < 0) return null;
        groups = [...left, ...Array(missing).fill('0'), ...right];
    } else {
        if (left.length !== 8) return null;
        groups = left;
    }

    const ints = [];
    for (const g of groups) {
        if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
        ints.push(parseInt(g, 16));
    }
    return ints;
}

export function isPrivateIpv6(ip) {
    const groups = expandIpv6(ip);
    if (!groups) return true; // Fail closed

    const isAllZero = groups.every((g) => g === 0);
    // :: (unspecified)
    if (isAllZero) return true;
    // ::1 (loopback)
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;

    // ::ffff:0:0/96 (IPv4-mapped IPv6) and ::/96 (IPv4-compatible)
    const isIpv4Mapped = groups.slice(0, 5).every((g) => g === 0) && (groups[5] === 0xffff || groups[5] === 0);
    if (isIpv4Mapped) {
        const a = (groups[6] >>> 8) & 255;
        const b = groups[6] & 255;
        const c = (groups[7] >>> 8) & 255;
        const d = groups[7] & 255;
        return isPrivateIpv4(`${a}.${b}.${c}.${d}`);
    }

    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
        const a = (groups[6] >>> 8) & 255;
        const b = groups[6] & 255;
        const c = (groups[7] >>> 8) & 255;
        const d = groups[7] & 255;
        return isPrivateIpv4(`${a}.${b}.${c}.${d}`);
    }

    // fc00::/7 (Unique Local Address, includes AWS IMDS fd00:ec2::254)
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-local)
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // fec0::/10 (Deprecated site-local)
    if ((groups[0] & 0xffc0) === 0xfec0) return true;
    // ff00::/8 (Multicast)
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // 100::/64 (Discard-only)
    if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true;
    // 2001:db8::/32 (Documentation)
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

    return false;
}

export function isPrivateOrReservedIp(rawIp) {
    if (!rawIp || typeof rawIp !== 'string') return true;
    const stripped = rawIp.trim().replace(/^\[|\]$/g, '');
    if (stripped.includes('%')) return true;
    const version = isIP(stripped);
    if (version === 4) return isPrivateIpv4(stripped);
    if (version === 6) return isPrivateIpv6(stripped);
    return true;
}

export function isBlockedHostname(hostname) {
    if (!hostname || typeof hostname !== 'string') return true;
    const lower = hostname.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    if (!lower) return true;
    if (BLOCKED_HOSTNAMES.has(lower)) return true;
    for (const suffix of BLOCKED_SUFFIXES) {
        if (lower.endsWith(suffix)) return true;
    }
    return false;
}

export async function assertSafeUrl(rawUrl, { lookupImpl = dnsLookup } = {}) {
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        throw new SsrfError(`Invalid URL: ${rawUrl}`, 'INVALID_URL');
    }

    if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
        throw new SsrfError(`Disallowed URL scheme "${parsed.protocol}"`, 'DISALLOWED_SCHEME');
    }

    if (parsed.username || parsed.password) {
        throw new SsrfError('URLs with embedded credentials are not allowed', 'DISALLOWED_CREDENTIALS');
    }

    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (!host) {
        throw new SsrfError('URL hostname is empty', 'EMPTY_HOSTNAME');
    }

    if (isBlockedHostname(host)) {
        throw new SsrfError(`Blocked internal/reserved hostname "${host}"`, 'BLOCKED_HOSTNAME');
    }

    const ipVersion = isIP(host);
    if (ipVersion !== 0) {
        if (isPrivateOrReservedIp(host)) {
            throw new SsrfError(`Blocked private or reserved IP address "${host}"`, 'BLOCKED_IP');
        }
        return { url: parsed, resolvedIps: [host] };
    }

    let records;
    try {
        records = await lookupImpl(host, { all: true, verbatim: true });
    } catch (err) {
        throw new SsrfError(`DNS resolution failed for "${host}": ${err.message}`, 'DNS_LOOKUP_FAILED');
    }

    if (!Array.isArray(records) || records.length === 0) {
        throw new SsrfError(`DNS resolution returned no addresses for "${host}"`, 'DNS_EMPTY');
    }

    const resolvedIps = [];
    for (const rec of records) {
        const addr = typeof rec === 'string' ? rec : rec?.address;
        if (!addr || isPrivateOrReservedIp(addr)) {
            throw new SsrfError(
                `Hostname "${host}" resolved to private or reserved IP "${addr}"`,
                'BLOCKED_RESOLVED_IP'
            );
        }
        resolvedIps.push(addr);
    }

    return { url: parsed, resolvedIps };
}

let cachedUndici = null;
async function getProxyDispatcher(proxyUrl) {
    if (!proxyUrl) return undefined;
    if (!cachedUndici) {
        try {
            cachedUndici = await import('undici');
        } catch {
            cachedUndici = {};
        }
    }
    if (cachedUndici.ProxyAgent) {
        return new cachedUndici.ProxyAgent(proxyUrl);
    }
    return undefined;
}

async function readResponseTextCapped(response, maxBytes) {
    if (!response.body || typeof response.body.getReader !== 'function') {
        const text = await response.text();
        return text.length > maxBytes ? text.slice(0, maxBytes) : text;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: false });
    let totalBytes = 0;
    let result = '';

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;

            if (totalBytes + value.byteLength > maxBytes) {
                const remaining = maxBytes - totalBytes;
                if (remaining > 0) {
                    result += decoder.decode(value.subarray(0, remaining), { stream: false });
                }
                await reader.cancel().catch(() => {});
                break;
            }

            totalBytes += value.byteLength;
            result += decoder.decode(value, { stream: true });
        }
        result += decoder.decode();
    } finally {
        reader.releaseLock();
    }

    return result;
}

export const DEFAULT_USER_AGENT =
    'Mozilla/5.0 (compatible; B2BContactEnricher/1.0; +https://apify.com/store)';

export async function safeFetchHtml(rawUrl, {
    fetchImpl = fetch,
    lookupImpl = dnsLookup,
    timeoutMs = 15000,
    maxRedirects = 5,
    maxBytes = 2_500_000,
    userAgent = DEFAULT_USER_AGENT,
    proxyUrl = null,
} = {}) {
    let currentUrl = rawUrl;
    const redirectChain = [];
    const dispatcher = await getProxyDispatcher(proxyUrl);

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        await assertSafeUrl(currentUrl, { lookupImpl });

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);

        let response;
        try {
            const fetchOptions = {
                method: 'GET',
                redirect: 'manual',
                signal: controller.signal,
                headers: {
                    'User-Agent': userAgent,
                    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                },
            };
            if (dispatcher) {
                fetchOptions.dispatcher = dispatcher;
            }
            response = await fetchImpl(currentUrl, fetchOptions);
        } catch (err) {
            clearTimeout(timer);
            if (err?.name === 'AbortError') {
                throw new Error(`Request timed out after ${timeoutMs}ms for ${currentUrl}`);
            }
            throw err;
        }

        if (REDIRECT_STATUSES.has(response.status)) {
            clearTimeout(timer);
            const location = response.headers?.get?.('location');
            if (!location) {
                throw new Error(`Redirect (${response.status}) missing Location header at ${currentUrl}`);
            }
            if (hop === maxRedirects) {
                throw new Error(`Exceeded maximum redirects (${maxRedirects}) starting from ${rawUrl}`);
            }
            const nextUrl = new URL(location, currentUrl).toString();
            redirectChain.push({ from: currentUrl, to: nextUrl, status: response.status });
            // Cancel unread redirect body to avoid leaking sockets
            if (response.body?.cancel) {
                await response.body.cancel().catch(() => {});
            }
            currentUrl = nextUrl;
            continue;
        }

        const headers = {};
        if (response.headers && typeof response.headers.forEach === 'function') {
            response.headers.forEach((value, key) => {
                headers[key.toLowerCase()] = value;
            });
        } else if (response.headers && typeof response.headers === 'object') {
            for (const [key, value] of Object.entries(response.headers)) {
                headers[key.toLowerCase()] = String(value);
            }
        }

        const contentType = (headers['content-type'] || '').toLowerCase();
        const isHtmlLike = !contentType
            || contentType.includes('text/html')
            || contentType.includes('application/xhtml+xml')
            || contentType.includes('text/plain');

        let html = '';
        try {
            if (isHtmlLike && response.status >= 200 && response.status < 400) {
                html = await readResponseTextCapped(response, maxBytes);
            } else if (response.body?.cancel) {
                await response.body.cancel().catch(() => {});
            }
        } finally {
            clearTimeout(timer);
        }

        return {
            ok: response.status >= 200 && response.status < 400,
            status: response.status,
            finalUrl: currentUrl,
            headers,
            contentType,
            isHtml: isHtmlLike,
            html,
            redirectChain,
        };
    }

    throw new Error(`Exceeded maximum redirects (${maxRedirects}) starting from ${rawUrl}`);
}
