/**
 * Shared zero-dependency HTTP, timing, formatting, and validation helpers
 * for x402 Gateway intelligence modules.
 */

export const DEFAULT_USER_AGENT = 'ApifyActorFactory-x402Gateway/1.0 (+https://github.com/FlamingoPg/apify-actor-factory)';

export function formatIsoNow(nowImpl = Date.now) {
    const ms = typeof nowImpl === 'function' ? nowImpl() : Date.now();
    return new Date(ms).toISOString();
}

export function clampInt(value, min, max, fallback) {
    const n = Number.parseInt(String(value ?? ''), 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
}

export function clampNumber(value, min, max, fallback) {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
}

export function normalizeOutputFormat(value, fallback = 'mcp_markdown') {
    const v = String(value || fallback).trim().toLowerCase();
    if (v === 'json' || v === 'mcp_markdown' || v === 'both') return v;
    return fallback;
}

export function sanitizeText(value, maxLen = 500) {
    const clean = String(value ?? '')
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    if (clean.length <= maxLen) return clean;
    return `${clean.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
}

export function estimateTokens(text) {
    const str = String(text || '');
    if (!str.trim()) return 0;
    const words = str.trim().split(/\s+/).length;
    const byChars = Math.ceil(str.length / 4);
    const byWords = Math.ceil(words * 1.33);
    return Math.round((byChars + byWords) / 2);
}

export function formatUsdCompact(num) {
    const n = Number(num);
    if (!Number.isFinite(n)) return 'N/A';
    const abs = Math.abs(n);
    const sign = n < 0 ? '-' : '';
    if (abs >= 1e12) return `${sign}$${(abs / 1e12).toFixed(2)}T`;
    if (abs >= 1e9) return `${sign}$${(abs / 1e9).toFixed(2)}B`;
    if (abs >= 1e6) return `${sign}$${(abs / 1e6).toFixed(2)}M`;
    if (abs >= 1e3) return `${sign}$${(abs / 1e3).toFixed(1)}K`;
    return `${sign}$${abs.toFixed(2)}`;
}

export function decodeHtmlEntities(input) {
    const named = {
        amp: '&',
        lt: '<',
        gt: '>',
        quot: '"',
        apos: "'",
        nbsp: ' ',
        ndash: '-',
        mdash: '--',
        rsquo: "'",
        lsquo: "'",
        rdquo: '"',
        ldquo: '"',
        hellip: '...',
        copy: '(c)',
        reg: '(R)',
        trade: '(TM)',
    };
    return String(input || '').replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (full, entity) => {
        const lower = entity.toLowerCase();
        if (lower.startsWith('#x')) {
            const cp = Number.parseInt(lower.slice(2), 16);
            return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        if (lower.startsWith('#')) {
            const cp = Number.parseInt(lower.slice(1), 10);
            return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        return Object.prototype.hasOwnProperty.call(named, lower) ? named[lower] : full;
    });
}

export async function fetchWithTimeout(url, init = {}, { fetchImpl = fetch, timeoutMs = 9500 } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`Timeout after ${timeoutMs}ms`)), timeoutMs);
    try {
        const headers = {
            'User-Agent': DEFAULT_USER_AGENT,
            ...(init.headers || {}),
        };
        return await fetchImpl(url, {
            ...init,
            headers,
            signal: controller.signal,
        });
    } finally {
        clearTimeout(timer);
    }
}

export async function fetchJsonSafe(url, init = {}, { fetchImpl = fetch, timeoutMs = 9500 } = {}) {
    try {
        const res = await fetchWithTimeout(url, {
            ...init,
            headers: {
                Accept: 'application/json',
                ...(init.headers || {}),
            },
        }, { fetchImpl, timeoutMs });
        const text = await res.text();
        let data = null;
        if (text) {
            try {
                data = JSON.parse(text);
            } catch {
                data = null;
            }
        }
        if (!res.ok) {
            return {
                ok: false,
                status: res.status,
                data,
                error: `HTTP ${res.status}`,
                headers: res.headers,
            };
        }
        if (data === null && text) {
            return {
                ok: false,
                status: res.status,
                data: null,
                error: 'Invalid JSON response',
                headers: res.headers,
            };
        }
        return {
            ok: true,
            status: res.status,
            data,
            error: null,
            headers: res.headers,
        };
    } catch (err) {
        return {
            ok: false,
            status: 0,
            data: null,
            error: err?.name === 'AbortError' ? `Request timed out (${timeoutMs}ms)` : (err?.message || 'Network error'),
            headers: null,
        };
    }
}

export async function fetchTextSafe(url, init = {}, { fetchImpl = fetch, timeoutMs = 9500 } = {}) {
    try {
        const res = await fetchWithTimeout(url, init, { fetchImpl, timeoutMs });
        const text = await res.text();
        if (!res.ok) {
            return {
                ok: false,
                status: res.status,
                text,
                error: `HTTP ${res.status}`,
                headers: res.headers,
            };
        }
        return {
            ok: true,
            status: res.status,
            text,
            error: null,
            headers: res.headers,
        };
    } catch (err) {
        return {
            ok: false,
            status: 0,
            text: '',
            error: err?.name === 'AbortError' ? `Request timed out (${timeoutMs}ms)` : (err?.message || 'Network error'),
            headers: null,
        };
    }
}
