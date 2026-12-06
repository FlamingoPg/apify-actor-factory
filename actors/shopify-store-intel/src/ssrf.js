import { resolve4 as dnsResolve4, resolve6 as dnsResolve6 } from 'node:dns/promises';
import net from 'node:net';

export const DEFAULT_USER_AGENT =
    'Mozilla/5.0 (compatible; ShopifyStoreIntelBot/1.0; +https://apify.com)';

const MAX_REDIRECTS = 5;
const DEFAULT_MAX_BYTES = 3_500_000;

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata.goog',
    'metadata',
    'instance-data',
    'instance-data.ec2.internal',
    'metadata.azure.com',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
    '.localhost',
    '.local',
    '.localdomain',
    '.internal',
    '.home.arpa',
    '.corp',
];

export class SsrfError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SsrfError';
        this.code = 'SSRF_BLOCKED';
    }
}

export function normalizeStoreUrl(rawUrl) {
    const trimmed = String(rawUrl ?? '').trim();
    if (!trimmed) {
        throw new SsrfError('SSRF blocked: Store URL is empty.');
    }
    // If the string already contains a scheme (e.g. http:, https:, file:, ftp:, javascript:, data:)
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
        return trimmed;
    }
    if (trimmed.startsWith('//')) {
        return `https:${trimmed}`;
    }
    return `https://${trimmed}`;
}

function parseIpv4ToInt(ip) {
    const parts = String(ip || '').split('.');
    if (parts.length !== 4) return null;
    let out = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const n = Number.parseInt(part, 10);
        if (n < 0 || n > 255) return null;
        out = ((out << 8) | n) >>> 0;
    }
    return out;
}

export function isBlockedIpv4(ip) {
    const addr = parseIpv4ToInt(ip);
    if (addr === null) return true;
    const o1 = (addr >>> 24) & 0xff;
    const o2 = (addr >>> 16) & 0xff;
    const o3 = (addr >>> 8) & 0xff;

    if (o1 === 0) return true; // 0.0.0.0/8
    if (o1 === 10) return true; // 10.0.0.0/8 RFC1918
    if (o1 === 100 && o2 >= 64 && o2 <= 127) return true; // 100.64.0.0/10 CGNAT
    if (o1 === 127) return true; // 127.0.0.0/8 loopback
    if (o1 === 169 && o2 === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // 172.16.0.0/12 RFC1918
    if (o1 === 192 && o2 === 0 && o3 === 0) return true; // 192.0.0.0/24 IETF protocol
    if (o1 === 192 && o2 === 0 && o3 === 2) return true; // 192.0.2.0/24 TEST-NET-1
    if (o1 === 192 && o2 === 168) return true; // 192.168.0.0/16 RFC1918
    if (o1 === 198 && (o2 === 18 || o2 === 19)) return true; // 198.18.0.0/15 benchmarking
    if (o1 === 198 && o2 === 51 && o3 === 100) return true; // 198.51.100.0/24 TEST-NET-2
    if (o1 === 203 && o2 === 0 && o3 === 113) return true; // 203.0.113.0/24 TEST-NET-3
    if (o1 >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved & broadcast
    return false;
}

function expandIpv6Hextets(rawIp) {
    const ip = String(rawIp || '').toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
    if (!ip || net.isIP(ip) !== 6) return null;

    let normalized = ip;
    const lastColon = ip.lastIndexOf(':');
    const tail = ip.slice(lastColon + 1);
    if (tail.includes('.')) {
        const v4 = parseIpv4ToInt(tail);
        if (v4 === null) return null;
        const hi = ((v4 >>> 16) & 0xffff).toString(16);
        const lo = (v4 & 0xffff).toString(16);
        normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
    }

    const halves = normalized.split('::');
    if (halves.length > 2) return null;

    const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;

    const full = halves.length === 2
        ? [...left, ...Array(missing).fill('0'), ...right]
        : left;
    if (full.length !== 8) return null;

    return full.map((h) => Number.parseInt(h, 16));
}

export function isBlockedIpv6(ip) {
    const hextets = expandIpv6Hextets(ip);
    if (!hextets) return true;

    if (hextets.every((h) => h === 0)) return true; // :: unspecified
    if (hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1) return true; // ::1 loopback

    const h0 = hextets[0];
    if ((h0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((h0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((h0 & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
    if ((h0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (h0 === 0x2001 && hextets[1] === 0x0db8) return true; // 2001:db8::/32 documentation

    const isV4Mapped = hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff;
    const isV4Compat = hextets.slice(0, 6).every((h) => h === 0);
    const isNat64 = hextets[0] === 0x0064 && hextets[1] === 0xff9b && hextets.slice(2, 6).every((h) => h === 0);

    if (isV4Mapped || isV4Compat || isNat64) {
        const a = (hextets[6] >>> 8) & 0xff;
        const b = hextets[6] & 0xff;
        const c = (hextets[7] >>> 8) & 0xff;
        const d = hextets[7] & 0xff;
        if (isBlockedIpv4(`${a}.${b}.${c}.${d}`)) return true;
    }

    if (h0 === 0x2002) {
        const a = (hextets[1] >>> 8) & 0xff;
        const b = hextets[1] & 0xff;
        const c = (hextets[2] >>> 8) & 0xff;
        const d = hextets[2] & 0xff;
        if (isBlockedIpv4(`${a}.${b}.${c}.${d}`)) return true;
    }

    return false;
}

export function isBlockedIp(rawIp) {
    const cleaned = String(rawIp || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
    const kind = net.isIP(cleaned);
    if (kind === 4) return isBlockedIpv4(cleaned);
    if (kind === 6) return isBlockedIpv6(cleaned);
    return true;
}

async function fetchWithAbort(url, init = {}, { fetchImpl = fetch, timeoutMs = 15000 } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    try {
        return await fetchImpl(url, {
            ...init,
            signal: controller.signal,
        });
    } finally {
        clearTimeout(timer);
    }
}

export async function defaultPublicDnsLookup(hostname, fetchImpl = fetch) {
    const withTimeout = (promise, ms) => {
        let timer;
        const timeoutPromise = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`DNS lookup timeout (${ms}ms)`)), ms);
            if (typeof timer.unref === 'function') timer.unref();
        });
        return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
    };

    const [r4, r6] = await Promise.allSettled([
        withTimeout(dnsResolve4(hostname), 2500),
        withTimeout(dnsResolve6(hostname), 2500),
    ]);

    const ips = new Set();
    if (r4.status === 'fulfilled' && Array.isArray(r4.value)) {
        for (const ip of r4.value) ips.add(ip);
    }
    if (r6.status === 'fulfilled' && Array.isArray(r6.value)) {
        for (const ip of r6.value) ips.add(ip);
    }
    if (ips.size > 0) {
        return [...ips].map((address) => ({ address }));
    }

    // Fallback to Google DoH (supports proxy-only environments where local UDP DNS is blocked)
    const dohResults = await Promise.allSettled([
        fetchWithAbort(
            `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
            { headers: { Accept: 'application/dns-json' } },
            { fetchImpl, timeoutMs: 3500 }
        ).then((r) => (r.ok ? r.json() : null)),
        fetchWithAbort(
            `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=AAAA`,
            { headers: { Accept: 'application/dns-json' } },
            { fetchImpl, timeoutMs: 3500 }
        ).then((r) => (r.ok ? r.json() : null)),
    ]);

    for (const res of dohResults) {
        if (res.status === 'fulfilled' && Array.isArray(res.value?.Answer)) {
            for (const ans of res.value.Answer) {
                if ((ans.type === 1 || ans.type === 28) && ans.data) {
                    ips.add(String(ans.data).trim());
                }
            }
        }
    }

    if (ips.size > 0) {
        return [...ips].map((address) => ({ address }));
    }

    const firstErr = r4.status === 'rejected'
        ? r4.reason
        : (r6.status === 'rejected' ? r6.reason : new Error('No DNS records found'));
    throw firstErr;
}

export async function assertSafePublicUrl(rawUrl, { dnsLookupImpl = null, fetchImpl = fetch } = {}) {
    const str = String(rawUrl ?? '').trim();
    if (!str) {
        throw new SsrfError('SSRF blocked: URL is required.');
    }

    let parsed;
    try {
        parsed = new URL(str);
    } catch {
        throw new SsrfError(`SSRF blocked: Invalid URL "${rawUrl}".`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new SsrfError(
            `SSRF blocked: Scheme "${parsed.protocol}" is not allowed. Only http: and https: are permitted.`
        );
    }

    if (parsed.username || parsed.password) {
        throw new SsrfError('SSRF blocked: URLs with embedded credentials are not allowed.');
    }

    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (!hostname) {
        throw new SsrfError('SSRF blocked: Missing hostname.');
    }

    if (BLOCKED_HOSTNAMES.has(hostname) || BLOCKED_HOSTNAME_SUFFIXES.some((sfx) => hostname.endsWith(sfx))) {
        throw new SsrfError(`SSRF blocked: Hostname "${hostname}" is local or reserved.`);
    }

    const unbracketed = hostname.replace(/^\[|\]$/g, '');
    const ipKind = net.isIP(unbracketed);
    if (ipKind === 4 || ipKind === 6) {
        if (isBlockedIp(unbracketed)) {
            throw new SsrfError(
                `SSRF blocked: Target IP "${unbracketed}" is private, loopback, link-local, or reserved.`
            );
        }
        return { parsed, resolvedIps: [unbracketed] };
    }

    // Block decimal / octal / hex IPv4 obfuscation (e.g. http://2130706433 or http://0x7f000001)
    if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(hostname)) {
        throw new SsrfError(`SSRF blocked: Numeric/obfuscated host "${hostname}" is not allowed.`);
    }

    if (!hostname.includes('.')) {
        throw new SsrfError(`SSRF blocked: Single-label non-FQDN hostname "${hostname}" is not allowed.`);
    }

    const resolver = dnsLookupImpl || ((host) => defaultPublicDnsLookup(host, fetchImpl));
    let records;
    try {
        records = await resolver(hostname);
    } catch (err) {
        throw new Error(`DNS resolution failed for "${hostname}": ${err.message}`);
    }

    const list = Array.isArray(records) ? records : (records ? [records] : []);
    const ips = list.map((r) => (typeof r === 'string' ? r : r?.address)).filter(Boolean);
    if (ips.length === 0) {
        throw new Error(`DNS resolution returned no IP addresses for "${hostname}".`);
    }

    for (const ip of ips) {
        if (isBlockedIp(ip)) {
            throw new SsrfError(`SSRF blocked: Hostname "${hostname}" resolved to private/reserved IP "${ip}".`);
        }
    }

    return { parsed, resolvedIps: ips };
}

export function getHeader(headers, name) {
    if (!headers) return null;
    if (typeof headers.get === 'function') return headers.get(name);
    const lower = name.toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === lower) return Array.isArray(v) ? v.join(', ') : String(v);
    }
    return null;
}

export function headersToObject(headers) {
    const out = {};
    if (!headers) return out;
    if (typeof headers.forEach === 'function') {
        headers.forEach((value, key) => {
            out[key.toLowerCase()] = String(value);
        });
        return out;
    }
    for (const [k, v] of Object.entries(headers)) {
        out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
    }
    return out;
}

async function readResponseTextBounded(res, maxBytes = DEFAULT_MAX_BYTES) {
    if (!res.body || typeof res.body.getReader !== 'function') {
        const text = await res.text();
        return text.length > maxBytes ? text.slice(0, maxBytes) : text;
    }

    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;

    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;
            const remaining = maxBytes - total;
            if (remaining <= 0) break;
            if (value.byteLength > remaining) {
                chunks.push(value.subarray(0, remaining));
                total += remaining;
                break;
            }
            chunks.push(value);
            total += value.byteLength;
        }
    } finally {
        try {
            await reader.cancel();
        } catch {
            // ignore cancel error
        }
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
}

/**
 * SSRF-hardened HTTP fetch that validates the initial URL and every redirect hop.
 */
export async function safeFetch(rawUrl, {
    headers = {},
    timeoutMs = 15000,
    maxBytes = DEFAULT_MAX_BYTES,
    maxRedirects = MAX_REDIRECTS,
    fetchImpl = fetch,
    dnsLookupImpl = null,
    dispatcher = undefined,
} = {}) {
    let currentUrl = rawUrl;
    const dnsCache = new Map();

    const cachedDns = async (host) => {
        if (dnsCache.has(host)) return dnsCache.get(host);
        const res = dnsLookupImpl
            ? await dnsLookupImpl(host)
            : await defaultPublicDnsLookup(host, fetchImpl);
        dnsCache.set(host, res);
        return res;
    };

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        await assertSafePublicUrl(currentUrl, { dnsLookupImpl: cachedDns, fetchImpl });

        const reqInit = {
            method: 'GET',
            redirect: 'manual',
            headers: {
                'User-Agent': DEFAULT_USER_AGENT,
                'Accept-Language': 'en-US,en;q=0.9',
                ...headers,
            },
        };
        if (dispatcher) {
            reqInit.dispatcher = dispatcher;
        }

        const res = await fetchWithAbort(currentUrl, reqInit, { fetchImpl, timeoutMs });
        const status = res.status;

        if (status >= 300 && status < 400) {
            const location = getHeader(res.headers, 'location');
            if (!location) {
                const text = await readResponseTextBounded(res, maxBytes);
                return {
                    ok: false,
                    status,
                    finalUrl: currentUrl,
                    headers: headersToObject(res.headers),
                    text,
                    error: `Redirect (${status}) missing Location header`,
                };
            }
            if (hop === maxRedirects) {
                throw new Error(`Too many redirects (>${maxRedirects}) for ${rawUrl}`);
            }
            currentUrl = new URL(location, currentUrl).toString();
            continue;
        }

        const text = await readResponseTextBounded(res, maxBytes);
        return {
            ok: res.ok,
            status,
            finalUrl: currentUrl,
            headers: headersToObject(res.headers),
            text,
            error: res.ok ? null : `HTTP ${status}`,
        };
    }

    throw new Error(`Too many redirects for ${rawUrl}`);
}

export async function safeFetchJson(rawUrl, options = {}) {
    try {
        const res = await safeFetch(rawUrl, {
            ...options,
            headers: {
                Accept: 'application/json, text/plain;q=0.8, */*;q=0.5',
                ...(options.headers || {}),
            },
        });
        if (!res.ok) {
            return { ...res, data: null };
        }
        try {
            const data = JSON.parse(res.text);
            return { ...res, data };
        } catch {
            return {
                ...res,
                ok: false,
                data: null,
                error: 'Invalid JSON response',
            };
        }
    } catch (err) {
        if (err instanceof SsrfError) throw err;
        return {
            ok: false,
            status: 0,
            finalUrl: rawUrl,
            headers: {},
            text: '',
            data: null,
            error: err?.name === 'AbortError'
                ? `Request timed out (${options.timeoutMs || 15000}ms)`
                : (err?.message || 'Network error'),
        };
    }
}

export async function safeFetchText(rawUrl, options = {}) {
    try {
        return await safeFetch(rawUrl, {
            ...options,
            headers: {
                Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                ...(options.headers || {}),
            },
        });
    } catch (err) {
        if (err instanceof SsrfError) throw err;
        return {
            ok: false,
            status: 0,
            finalUrl: rawUrl,
            headers: {},
            text: '',
            error: err?.name === 'AbortError'
                ? `Request timed out (${options.timeoutMs || 15000}ms)`
                : (err?.message || 'Network error'),
        };
    }
}
