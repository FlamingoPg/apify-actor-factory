import { resolve4 as dnsResolve4, resolve6 as dnsResolve6 } from 'node:dns/promises';
import net from 'node:net';

import {
    clampInt,
    decodeHtmlEntities,
    estimateTokens,
    fetchWithTimeout,
    formatIsoNow,
    normalizeOutputFormat,
    sanitizeText,
} from './http_utils.js';

export const WEBPAGE_MARKDOWN_SCHEMA = {
    name: 'webpage_markdown_mcp',
    title: 'SSRF-Hardened Webpage-to-Markdown & Structured Metadata Extractor',
    description: 'Fetch any public HTTP(S) webpage through strict SSRF protection (blocks localhost, RFC1918, link-local, IPv6 ULA, cloud metadata 169.254.169.254, private DNS & redirects) and extract clean LLM-ready Markdown, JSON-LD, OpenGraph/Twitter metadata, links, and token count.',
    priceUsd: '0.02',
    category: 'ai-agents',
    tags: ['markdown', 'html-to-markdown', 'rag', 'json-ld', 'opengraph', 'web-extractor', 'ssrf-safe', 'mcp'],
    exampleInput: {
        url: 'https://example.com',
        includeLinks: true,
        includeJsonLd: true,
        mainContentOnly: true,
        maxChars: 12000,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['url'],
        properties: {
            url: {
                type: 'string',
                description: 'Public http:// or https:// URL to fetch and convert to Markdown.',
            },
            includeLinks: {
                type: 'boolean',
                description: 'Extract deduplicated hyperlinks with internal/external classification.',
                default: true,
            },
            includeJsonLd: {
                type: 'boolean',
                description: 'Extract and parse <script type="application/ld+json"> structured data blocks.',
                default: true,
            },
            mainContentOnly: {
                type: 'boolean',
                description: 'Prefer <main> or <article> content and strip nav/footer boilerplate when available.',
                default: true,
            },
            maxChars: {
                type: 'integer',
                description: 'Maximum characters of extracted page Markdown (500-50000).',
                minimum: 500,
                maximum: 50000,
                default: 16000,
            },
            maxLinks: {
                type: 'integer',
                description: 'Maximum extracted links to return (0-200).',
                minimum: 0,
                maximum: 200,
                default: 50,
            },
            outputFormat: {
                type: 'string',
                enum: ['json', 'mcp_markdown', 'both'],
                default: 'mcp_markdown',
            },
        },
    },
    outputSchema: {
        type: 'object',
        required: ['generatedAt', 'url', 'finalUrl', 'httpStatus', 'metadata', 'jsonLd', 'links', 'stats', 'contentMarkdown'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            url: { type: 'string' },
            finalUrl: { type: 'string' },
            httpStatus: { type: 'integer' },
            contentType: { type: ['string', 'null'] },
            title: { type: ['string', 'null'] },
            metadata: { type: 'object' },
            jsonLd: { type: 'array' },
            links: { type: 'array' },
            stats: {
                type: 'object',
                properties: {
                    charCount: { type: 'integer' },
                    wordCount: { type: 'integer' },
                    estimatedTokens: { type: 'integer' },
                    linksFound: { type: 'integer' },
                    jsonLdBlocks: { type: 'integer' },
                    truncated: { type: 'boolean' },
                },
            },
            contentMarkdown: { type: 'string' },
            markdown: { type: ['string', 'null'] },
        },
    },
};

const MAX_RESPONSE_BYTES = 1_500_000;

async function defaultPublicDnsLookup(hostname, fetchImpl = fetch) {
    const withTimeout = (promise, ms) => {
        let timer;
        const timeoutPromise = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`DNS lookup timeout (${ms}ms)`)), ms);
            if (typeof timer.unref === 'function') timer.unref();
        });
        return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
    };

    // 1. Fast non-blocking c-ares A & AAAA resolution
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

    // 2. Fallback to Google DoH (handles proxy-only networks where local UDP DNS is blocked)
    const dohResults = await Promise.allSettled([
        fetchWithTimeout(
            `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
            { headers: { Accept: 'application/dns-json' } },
            { fetchImpl, timeoutMs: 3500 }
        ).then((r) => (r.ok ? r.json() : null)),
        fetchWithTimeout(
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
const MAX_REDIRECTS = 5;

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
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
    '.localhost',
    '.local',
    '.localdomain',
    '.internal',
    '.home.arpa',
];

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

    // Handle trailing dotted IPv4 segment (e.g. ::ffff:127.0.0.1)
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

    const isAllZero = hextets.every((h) => h === 0);
    if (isAllZero) return true; // :: unspecified

    const isLoopback = hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1;
    if (isLoopback) return true; // ::1 loopback

    const h0 = hextets[0];
    if ((h0 & 0xfe00) === 0xfc00) return true; // fc00::/7 Unique Local Address (ULA)
    if ((h0 & 0xffc0) === 0xfe80) return true; // fe80::/10 Link-Local
    if ((h0 & 0xffc0) === 0xfec0) return true; // fec0::/10 Deprecated Site-Local
    if ((h0 & 0xff00) === 0xff00) return true; // ff00::/8 Multicast
    if (h0 === 0x2001 && hextets[1] === 0x0db8) return true; // 2001:db8::/32 documentation

    // IPv4-mapped ::ffff:0:0/96
    const isV4Mapped = hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff;
    // IPv4-compatible ::/96
    const isV4Compat = hextets.slice(0, 6).every((h) => h === 0);
    // NAT64 64:ff9b::/96
    const isNat64 = hextets[0] === 0x0064 && hextets[1] === 0xff9b && hextets.slice(2, 6).every((h) => h === 0);

    if (isV4Mapped || isV4Compat || isNat64) {
        const a = (hextets[6] >>> 8) & 0xff;
        const b = hextets[6] & 0xff;
        const c = (hextets[7] >>> 8) & 0xff;
        const d = hextets[7] & 0xff;
        if (isBlockedIpv4(`${a}.${b}.${c}.${d}`)) return true;
    }

    // 6to4 2002::/16 embeds IPv4 in hextets[1..2]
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

export async function assertSafePublicUrl(rawUrl, { dnsLookupImpl = null, fetchImpl = fetch } = {}) {
    const str = String(rawUrl || '').trim();
    if (!str) {
        throw new Error('SSRF blocked: URL is required.');
    }

    let parsed;
    try {
        parsed = new URL(str);
    } catch {
        throw new Error(`SSRF blocked: Invalid URL "${rawUrl}".`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`SSRF blocked: Scheme "${parsed.protocol}" is not allowed. Only http: and https: are permitted.`);
    }

    if (parsed.username || parsed.password) {
        throw new Error('SSRF blocked: URLs containing embedded credentials are not allowed.');
    }

    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (!hostname) {
        throw new Error('SSRF blocked: Missing hostname.');
    }

    if (BLOCKED_HOSTNAMES.has(hostname) || BLOCKED_HOSTNAME_SUFFIXES.some((sfx) => hostname.endsWith(sfx))) {
        throw new Error(`SSRF blocked: Hostname "${hostname}" is reserved/local.`);
    }

    const unbracketed = hostname.replace(/^\[|\]$/g, '');
    const ipType = net.isIP(unbracketed);
    if (ipType === 4 || ipType === 6) {
        if (isBlockedIp(unbracketed)) {
            throw new Error(`SSRF blocked: Target IP "${unbracketed}" is private, loopback, link-local, or reserved.`);
        }
        return { parsed, resolvedIps: [unbracketed] };
    }

    // Must contain at least one dot for a public FQDN
    if (!hostname.includes('.')) {
        throw new Error(`SSRF blocked: Non-FQDN single-label hostname "${hostname}" is not allowed.`);
    }

    // Resolve DNS and verify every returned IP is public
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
            throw new Error(`SSRF blocked: Hostname "${hostname}" resolved to private/reserved IP "${ip}".`);
        }
    }

    return { parsed, resolvedIps: ips };
}

function getHeader(headers, name) {
    if (!headers) return null;
    if (typeof headers.get === 'function') return headers.get(name);
    const target = name.toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === target) return Array.isArray(v) ? v[0] : String(v);
    }
    return null;
}

async function readBoundedText(res, maxBytes = MAX_RESPONSE_BYTES) {
    const contentLength = Number.parseInt(String(getHeader(res.headers, 'content-length') || ''), 10);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
        throw new Error(`Response body too large (${contentLength} bytes exceeds ${maxBytes} byte limit).`);
    }

    if (res.body && typeof res.body.getReader === 'function') {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const buf = Buffer.from(value);
            total += buf.length;
            if (total > maxBytes) {
                await reader.cancel().catch(() => {});
                throw new Error(`Response body exceeded ${maxBytes} byte safety limit.`);
            }
            chunks.push(buf);
        }
        return Buffer.concat(chunks).toString('utf8');
    }

    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
        return Buffer.from(text, 'utf8').subarray(0, maxBytes).toString('utf8');
    }
    return text;
}

function parseMetaAttributes(tagHtml) {
    const attrs = {};
    const re = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
    let m;
    while ((m = re.exec(tagHtml)) !== null) {
        const key = m[1].toLowerCase();
        const val = decodeHtmlEntities(m[2] ?? m[3] ?? m[4] ?? '').trim();
        attrs[key] = val;
    }
    return attrs;
}

export function extractMetadataAndJsonLd(html, baseUrl, { includeJsonLd = true } = {}) {
    const str = String(html || '');

    const titleMatch = str.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
    const title = titleMatch ? sanitizeText(decodeHtmlEntities(titleMatch[1]), 240) : null;

    const langMatch = str.match(/<html\b[^>]*\blang=["']([^"']+)["']/i);
    const language = langMatch ? langMatch[1].trim() : null;

    let canonicalUrl = null;
    const linkRe = /<link\b[^>]*>/gi;
    let lm;
    while ((lm = linkRe.exec(str)) !== null) {
        const attrs = parseMetaAttributes(lm[0]);
        if (attrs.rel && attrs.rel.toLowerCase().split(/\s+/).includes('canonical') && attrs.href) {
            try {
                canonicalUrl = new URL(attrs.href, baseUrl).toString();
            } catch {
                canonicalUrl = attrs.href;
            }
            break;
        }
    }

    const openGraph = {};
    const twitter = {};
    let description = null;
    let author = null;
    let publishedTime = null;

    const metaRe = /<meta\b[^>]*>/gi;
    let mm;
    while ((mm = metaRe.exec(str)) !== null) {
        const attrs = parseMetaAttributes(mm[0]);
        const name = (attrs.name || '').toLowerCase();
        const prop = (attrs.property || '').toLowerCase();
        const content = attrs.content || '';
        if (!content) continue;

        if (name === 'description' && !description) description = sanitizeText(content, 400);
        if (name === 'author' && !author) author = sanitizeText(content, 120);
        if (prop === 'article:published_time' || name === 'pubdate' || name === 'date') {
            if (!publishedTime) publishedTime = content;
        }
        if (prop.startsWith('og:')) {
            openGraph[prop.slice(3)] = sanitizeText(content, 400);
        }
        if (name.startsWith('twitter:') || prop.startsWith('twitter:')) {
            const key = (name.startsWith('twitter:') ? name : prop).slice(8);
            twitter[key] = sanitizeText(content, 400);
        }
    }

    const jsonLd = [];
    if (includeJsonLd) {
        const ldRe = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
        let sm;
        while ((sm = ldRe.exec(str)) !== null && jsonLd.length < 10) {
            const rawJson = sm[1].trim();
            if (!rawJson) continue;
            try {
                const parsed = JSON.parse(rawJson);
                jsonLd.push(parsed);
            } catch {
                // Ignore malformed JSON-LD blocks gracefully
            }
        }
    }

    return {
        title: title || openGraph.title || twitter.title || null,
        metadata: {
            description: description || openGraph.description || twitter.description || null,
            canonicalUrl,
            language,
            author,
            publishedTime,
            openGraph,
            twitter,
        },
        jsonLd,
    };
}

export function extractLinksFromHtml(html, baseUrl, maxLinks = 50) {
    if (maxLinks <= 0) return [];
    const baseHost = new URL(baseUrl).hostname.toLowerCase();
    const seen = new Set();
    const links = [];

    const aRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
    let m;
    while ((m = aRe.exec(String(html || ''))) !== null) {
        const attrs = parseMetaAttributes(m[1]);
        const href = attrs.href;
        if (!href || href.startsWith('#') || /^(?:javascript|mailto|tel|data):/i.test(href)) continue;

        let resolved;
        try {
            const u = new URL(href, baseUrl);
            if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
            u.hash = '';
            resolved = u.toString();
        } catch {
            continue;
        }

        if (seen.has(resolved)) continue;
        seen.add(resolved);

        const text = sanitizeText(decodeHtmlEntities(m[2].replace(/<[^>]+>/g, ' ')), 140);
        const linkHost = new URL(resolved).hostname.toLowerCase();
        links.push({
            url: resolved,
            text: text || null,
            type: linkHost === baseHost ? 'internal' : 'external',
        });

        if (links.length >= maxLinks) break;
    }

    return links;
}

export function htmlToCleanMarkdown(html, baseUrl, { mainContentOnly = true, maxChars = 16000 } = {}) {
    let working = String(html || '');

    // Strip non-content tags & comments first
    working = working
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<(script|style|noscript|svg|iframe|template|canvas)\b[^>]*>[\s\S]*?<\/\1>/gi, '');

    // Prefer <main> or <article> when mainContentOnly is enabled
    if (mainContentOnly) {
        const mainMatch = working.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i)
            || working.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i);
        if (mainMatch && mainMatch[1].replace(/<[^>]+>/g, '').trim().length >= 80) {
            working = mainMatch[1];
        } else {
            const bodyMatch = working.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
            if (bodyMatch) working = bodyMatch[1];
            working = working.replace(/<(nav|footer|aside)\b[^>]*>[\s\S]*?<\/\1>/gi, '');
        }
    } else {
        const bodyMatch = working.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
        if (bodyMatch) working = bodyMatch[1];
    }

    // Code blocks <pre>...</pre>
    working = working.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_, inner) => {
        const code = decodeHtmlEntities(inner.replace(/<[^>]+>/g, '')).trim();
        return `\n\n\`\`\`\n${code}\n\`\`\`\n\n`;
    });

    // Headings h1-h6
    for (let level = 1; level <= 6; level += 1) {
        const re = new RegExp(`<h${level}\\b[^>]*>([\\s\\S]*?)<\\/h${level}>`, 'gi');
        working = working.replace(re, (_, inner) => {
            const text = sanitizeText(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')), 300);
            return text ? `\n\n${'#'.repeat(level)} ${text}\n\n` : '';
        });
    }

    // Links <a href="...">text</a>
    working = working.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_, attrStr, inner) => {
        const attrs = parseMetaAttributes(attrStr);
        const text = sanitizeText(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')), 200);
        if (!text) return '';
        if (!attrs.href || /^(?:javascript|data):/i.test(attrs.href)) return text;
        try {
            const abs = new URL(attrs.href, baseUrl).toString();
            return `[${text}](${abs})`;
        } catch {
            return text;
        }
    });

    // Inline formatting
    working = working
        .replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => `**${inner.replace(/<[^>]+>/g, '').trim()}**`)
        .replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => `*${inner.replace(/<[^>]+>/g, '').trim()}*`)
        .replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, inner) => `\`${decodeHtmlEntities(inner.replace(/<[^>]+>/g, '').trim())}\``);

    // Blockquotes, list items, table cells, paragraphs, line breaks
    working = working
        .replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, inner) => {
            const txt = sanitizeText(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')), 1000);
            return txt ? `\n\n> ${txt}\n\n` : '';
        })
        .replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
            const txt = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
            return txt ? `\n- ${txt}` : '';
        })
        .replace(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi, (_, inner) => {
            const cells = [];
            const cellRe = /<(?:th|td)\b[^>]*>([\s\S]*?)<\/(?:th|td)>/gi;
            let cm;
            while ((cm = cellRe.exec(inner)) !== null) {
                cells.push(sanitizeText(decodeHtmlEntities(cm[1].replace(/<[^>]+>/g, ' ')), 160));
            }
            return cells.length > 0 ? `\n| ${cells.join(' | ')} |` : '';
        })
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<hr\s*\/?>/gi, '\n\n---\n\n')
        .replace(/<\/(p|div|section|header|article|ul|ol|table|dl|dd|dt)>/gi, '\n\n')
        .replace(/<[^>]+>/g, '');

    let cleaned = decodeHtmlEntities(working)
        .replace(/\r\n/g, '\n')
        .replace(/[ \t]+\n/g, '\n')
        .replace(/\n[ \t]+/g, '\n')
        .replace(/[ \t]{2,}/g, ' ')
        .replace(/\n{3,}/g, '\n\n')
        .trim();

    let truncated = false;
    if (cleaned.length > maxChars) {
        cleaned = `${cleaned.slice(0, maxChars).trimEnd()}\n\n...[truncated at ${maxChars} chars]`;
        truncated = true;
    }

    return { contentMarkdown: cleaned, truncated };
}

function buildMarkdownBrief(result) {
    const lines = [
        `# ${result.title || result.finalUrl}`,
        '',
        `- **URL**: ${result.finalUrl}`,
        `- **HTTP Status**: ${result.httpStatus} (${result.contentType || 'unknown'})`,
        `- **Estimated LLM Tokens**: ~${result.stats.estimatedTokens} (${result.stats.wordCount} words, ${result.stats.charCount} chars${result.stats.truncated ? ', truncated' : ''})`,
    ];

    if (result.metadata.description) {
        lines.push(`- **Description**: ${result.metadata.description}`);
    }
    if (result.metadata.canonicalUrl) {
        lines.push(`- **Canonical URL**: ${result.metadata.canonicalUrl}`);
    }
    if (result.jsonLd.length > 0) {
        const types = result.jsonLd
            .map((obj) => (Array.isArray(obj?.['@type']) ? obj['@type'].join(',') : obj?.['@type']))
            .filter(Boolean);
        lines.push(`- **JSON-LD Blocks**: ${result.jsonLd.length}${types.length > 0 ? ` (${types.join(', ')})` : ''}`);
    }

    lines.push('', '---', '', result.contentMarkdown);

    if (result.links.length > 0) {
        lines.push('', '## Extracted Links (Top 15)', '');
        for (const l of result.links.slice(0, 15)) {
            lines.push(`- [${l.text || l.url}](${l.url}) (${l.type})`);
        }
    }

    return lines.join('\n');
}

export async function runWebpageMarkdown(rawInput = {}, {
    fetchImpl = fetch,
    dnsLookupImpl = null,
    nowImpl = Date.now,
} = {}) {
    const initialUrl = String(rawInput.url || '').trim();
    if (!initialUrl) {
        throw new Error('Input requires "url" (public http:// or https:// URL).');
    }

    const includeLinks = rawInput.includeLinks !== false;
    const includeJsonLd = rawInput.includeJsonLd !== false;
    const mainContentOnly = rawInput.mainContentOnly !== false;
    const maxChars = clampInt(rawInput.maxChars, 500, 50000, 16000);
    const maxLinks = clampInt(rawInput.maxLinks, 0, 200, 50);
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');

    let currentUrl = initialUrl;
    let response = null;

    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
        await assertSafePublicUrl(currentUrl, { dnsLookupImpl, fetchImpl });

        response = await fetchWithTimeout(currentUrl, {
            method: 'GET',
            redirect: 'manual',
            headers: {
                Accept: 'text/html,application/xhtml+xml,text/markdown,text/plain;q=0.9,*/*;q=0.1',
            },
        }, { fetchImpl, timeoutMs: 9500 });

        if ([301, 302, 303, 307, 308].includes(response.status)) {
            const location = getHeader(response.headers, 'location');
            if (!location) {
                break;
            }
            if (hop === MAX_REDIRECTS) {
                throw new Error(`Too many redirects (>${MAX_REDIRECTS}).`);
            }
            currentUrl = new URL(location, currentUrl).toString();
            continue;
        }
        break;
    }

    const contentType = getHeader(response.headers, 'content-type') || 'text/html';
    const mediaType = contentType.split(';')[0].trim().toLowerCase();
    const allowedMedia = [
        'text/html',
        'application/xhtml+xml',
        'text/plain',
        'text/markdown',
        'application/json',
        'application/xml',
        'text/xml',
    ];
    if (mediaType && !allowedMedia.includes(mediaType) && !mediaType.startsWith('text/')) {
        throw new Error(`Unsupported binary/non-text content-type "${mediaType}".`);
    }

    const rawBody = await readBoundedText(response, MAX_RESPONSE_BYTES);
    const isHtml = mediaType.includes('html') || /^\s*<!doctype html|<html\b/i.test(rawBody);

    let title = null;
    let metadata = {
        description: null,
        canonicalUrl: null,
        language: null,
        author: null,
        publishedTime: null,
        openGraph: {},
        twitter: {},
    };
    let jsonLd = [];
    let links = [];
    let contentMarkdown = '';
    let truncated = false;

    if (isHtml) {
        const meta = extractMetadataAndJsonLd(rawBody, currentUrl, { includeJsonLd });
        title = meta.title;
        metadata = meta.metadata;
        jsonLd = meta.jsonLd;
        links = includeLinks ? extractLinksFromHtml(rawBody, currentUrl, maxLinks) : [];
        const converted = htmlToCleanMarkdown(rawBody, currentUrl, { mainContentOnly, maxChars });
        contentMarkdown = converted.contentMarkdown;
        truncated = converted.truncated;
    } else {
        contentMarkdown = rawBody.trim();
        if (contentMarkdown.length > maxChars) {
            contentMarkdown = `${contentMarkdown.slice(0, maxChars).trimEnd()}\n\n...[truncated at ${maxChars} chars]`;
            truncated = true;
        }
    }

    const wordCount = contentMarkdown.trim() ? contentMarkdown.trim().split(/\s+/).length : 0;
    const stats = {
        charCount: contentMarkdown.length,
        wordCount,
        estimatedTokens: estimateTokens(contentMarkdown),
        linksFound: links.length,
        jsonLdBlocks: jsonLd.length,
        truncated,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        url: initialUrl,
        finalUrl: currentUrl,
        httpStatus: response.status,
        contentType: mediaType || null,
        title,
        metadata,
        jsonLd,
        links,
        stats,
        contentMarkdown,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
