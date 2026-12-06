import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP } from 'node:net';

export class SsrfError extends Error {
    constructor(message, code = 'SSRF_BLOCKED') {
        super(message);
        this.name = 'SsrfError';
        this.code = code;
    }
}

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'instance-data',
    'instance-data.ec2.internal',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
    '.localhost',
    '.local',
    '.localdomain',
    '.internal',
    '.home.arpa',
];

/**
 * Parse a dotted-quad IPv4 string into a 32-bit unsigned integer, or null if invalid.
 */
function parseIpv4ToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const n = Number(part);
        if (n < 0 || n > 255) return null;
        value = ((value << 8) | n) >>> 0;
    }
    return value;
}

const BLOCKED_IPV4_CIDRS = [
    ['0.0.0.0', 8],          // Unspecified / current network
    ['10.0.0.0', 8],         // RFC 1918 private
    ['100.64.0.0', 10],      // CGNAT / shared address space
    ['127.0.0.0', 8],        // Loopback
    ['169.254.0.0', 16],     // Link-local & cloud metadata (169.254.169.254)
    ['172.16.0.0', 12],      // RFC 1918 private
    ['192.0.0.0', 24],       // IETF protocol assignments
    ['192.0.2.0', 24],       // TEST-NET-1
    ['192.88.99.0', 24],     // 6to4 relay anycast
    ['192.168.0.0', 16],     // RFC 1918 private
    ['198.18.0.0', 15],      // Benchmarking
    ['198.51.100.0', 24],    // TEST-NET-2
    ['203.0.113.0', 24],     // TEST-NET-3
    ['224.0.0.0', 4],        // Multicast
    ['240.0.0.0', 4],        // Reserved & broadcast (255.255.255.255)
].map(([cidrIp, prefix]) => {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return {
        network: (parseIpv4ToInt(cidrIp) & mask) >>> 0,
        mask,
    };
});

export function isBlockedIpv4(ip) {
    const intVal = parseIpv4ToInt(ip);
    if (intVal === null) return true;
    for (const { network, mask } of BLOCKED_IPV4_CIDRS) {
        if (((intVal & mask) >>> 0) === network) {
            return true;
        }
    }
    return false;
}

/**
 * Expand an IPv6 address (with optional IPv4-embedded tail) into 8 x 16-bit numbers.
 */
function parseIpv6ToGroups(rawIp) {
    const ip = rawIp.split('%')[0].toLowerCase();
    const doubleColonParts = ip.split('::');
    if (doubleColonParts.length > 2) return null;

    const expandSide = (side) => {
        if (!side) return [];
        const tokens = side.split(':');
        const out = [];
        for (let i = 0; i < tokens.length; i += 1) {
            const tok = tokens[i];
            if (tok.includes('.')) {
                // Embedded IPv4 must be last token
                if (i !== tokens.length - 1) return null;
                const v4 = parseIpv4ToInt(tok);
                if (v4 === null) return null;
                out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
                out.push(parseInt(tok, 16));
            }
        }
        return out;
    };

    const left = expandSide(doubleColonParts[0]);
    if (left === null) return null;

    if (doubleColonParts.length === 1) {
        return left.length === 8 ? left : null;
    }

    const right = expandSide(doubleColonParts[1]);
    if (right === null) return null;

    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;

    return [...left, ...new Array(missing).fill(0), ...right];
}

function groupsToIpv4String(high16, low16) {
    return [
        (high16 >>> 8) & 0xff,
        high16 & 0xff,
        (low16 >>> 8) & 0xff,
        low16 & 0xff,
    ].join('.');
}

export function isBlockedIpv6(ip) {
    const g = parseIpv6ToGroups(ip);
    if (!g) return true;

    const allZero = g.every((x) => x === 0);
    if (allZero) return true; // ::/128 unspecified

    const isLoopback = g.slice(0, 7).every((x) => x === 0) && g[7] === 1;
    if (isLoopback) return true; // ::1/128

    // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
    const isV4Mapped = g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0x0000);
    if (isV4Mapped) {
        return isBlockedIpv4(groupsToIpv4String(g[6], g[7]));
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
        if (g[2] === 0x0001) return true;
        if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
            return isBlockedIpv4(groupsToIpv4String(g[6], g[7]));
        }
    }

    // 6to4 2002::/16 (embeds IPv4 in g[1], g[2])
    if (g[0] === 0x2002) {
        return isBlockedIpv4(groupsToIpv4String(g[1], g[2]));
    }

    // Discard-only 100::/64
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;

    // Documentation 2001:db8::/32
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

    // Unique local addresses (fc00::/7)
    if ((g[0] & 0xfe00) === 0xfc00) return true;

    // Link-local (fe80::/10) and deprecated site-local (fec0::/10)
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;

    // Multicast (ff00::/8)
    if ((g[0] & 0xff00) === 0xff00) return true;

    return false;
}

export function isBlockedIp(rawIp) {
    const cleaned = String(rawIp || '').trim().replace(/^\[|\]$/g, '');
    const ipVersion = isIP(cleaned.split('%')[0]);
    if (ipVersion === 4) return isBlockedIpv4(cleaned);
    if (ipVersion === 6) return isBlockedIpv6(cleaned);
    return true;
}

export function isBlockedHostname(hostname) {
    const clean = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!clean) return true;
    if (BLOCKED_HOSTNAMES.has(clean)) return true;
    for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
        if (clean.endsWith(suffix)) return true;
    }
    return false;
}

/**
 * Strictly validate a target URL against SSRF vectors:
 * - Only http:// and https:// schemes allowed
 * - No embedded credentials
 * - Blocks localhost/internal/metadata hostnames
 * - Blocks IPv4/IPv6 private, loopback, link-local, metadata, CGNAT, multicast, reserved ranges
 * - Resolves DNS and validates every returned A / AAAA record
 */
export async function assertSafePublicUrl(rawUrl, { lookupImpl = dnsLookup } = {}) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
        throw new SsrfError('URL must be a non-empty string.', 'INVALID_URL');
    }

    let parsed;
    try {
        parsed = new URL(rawUrl.trim());
    } catch {
        throw new SsrfError(`Invalid URL syntax: "${rawUrl}"`, 'INVALID_URL');
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new SsrfError(
            `Unsupported URL scheme "${parsed.protocol}". Only http: and https: are permitted.`,
            'SSRF_BLOCKED'
        );
    }

    if (parsed.username || parsed.password) {
        throw new SsrfError('URLs with embedded credentials are not allowed.', 'SSRF_BLOCKED');
    }

    const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
    if (isBlockedHostname(bareHost)) {
        throw new SsrfError(`Blocked hostname "${bareHost}" (internal/loopback/metadata).`, 'SSRF_BLOCKED');
    }

    const literalIpVersion = isIP(bareHost.split('%')[0]);
    if (literalIpVersion !== 0) {
        if (isBlockedIp(bareHost)) {
            throw new SsrfError(`Blocked IP address "${bareHost}" (private/loopback/link-local/reserved).`, 'SSRF_BLOCKED');
        }
        return { url: parsed, resolvedAddresses: [bareHost] };
    }

    let records;
    try {
        records = await lookupImpl(bareHost, { all: true, verbatim: true });
    } catch (err) {
        throw new SsrfError(`DNS resolution failed for "${bareHost}": ${err.message}`, 'SSRF_DNS_FAILED');
    }

    const list = Array.isArray(records) ? records : (records ? [records] : []);
    if (list.length === 0) {
        throw new SsrfError(`DNS resolution returned no addresses for "${bareHost}".`, 'SSRF_DNS_FAILED');
    }

    const resolvedAddresses = [];
    for (const rec of list) {
        const addr = typeof rec === 'string' ? rec : rec?.address;
        if (!addr || isBlockedIp(addr)) {
            throw new SsrfError(
                `Hostname "${bareHost}" resolved to blocked IP "${addr || 'unknown'}".`,
                'SSRF_BLOCKED'
            );
        }
        resolvedAddresses.push(addr);
    }

    return { url: parsed, resolvedAddresses };
}
