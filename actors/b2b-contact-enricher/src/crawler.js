import { load } from 'cheerio';
import { getRootDomain } from './extractor.js';
import { safeFetchHtml, SsrfError } from './ssrf.js';

const NON_HTML_EXT_RE = /\.(?:pdf|png|jpe?g|gif|webp|svg|ico|bmp|avif|mp4|mp3|wav|avi|mov|webm|zip|gz|tar|rar|7z|css|js|mjs|json|xml|rss|atom|woff2?|ttf|eot|dmg|exe|apk|csv|xlsx?|docx?|pptx?)$/i;

const TRACKING_PARAMS = new Set([
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'msclkid', 'mc_cid', 'mc_eid', 'ref', '_ga', '_gl',
]);

const HIGH_SIGNAL_PATH_RULES = [
    { score: 100, re: /(?:^|\/)(?:contact|contact-us|contactus|get-in-touch|reach-us|kontakt|contacto|contactez-nous)(?:\/|$)/i },
    { score: 92, re: /(?:^|\/)(?:impressum|imprint|legal-notice|mentions-legales)(?:\/|$)/i },
    { score: 86, re: /(?:^|\/)(?:about|about-us|aboutus|company|who-we-are|our-company|uber-uns|a-propos)(?:\/|$)/i },
    { score: 82, re: /(?:^|\/)(?:team|our-team|leadership|management|people|founders|executives|board)(?:\/|$)/i },
    { score: 74, re: /(?:^|\/)(?:support|help|customer-service|sales|enterprise|partners|press|media|newsroom)(?:\/|$)/i },
    { score: 64, re: /(?:^|\/)(?:legal|privacy|privacy-policy|terms|security|trust)(?:\/|$)/i },
];

const HIGH_SIGNAL_ANCHOR_RULES = [
    { score: 90, re: /\b(?:contact(?:\s+us)?|get\s+in\s+touch|kontakt|impressum|imprint)\b/i },
    { score: 76, re: /\b(?:about(?:\s+us)?|company|our\s+team|leadership|founders)\b/i },
    { score: 65, re: /\b(?:support|sales|press|media|legal|privacy(?:\s+policy)?)\b/i },
];

const LOW_SIGNAL_PATH_RE = /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|register|cart|checkout|search|blog\/page|tag\/|category\/|wp-admin|wp-login|cdn-cgi\/)(?:\/|$)/i;

export function normalizeTargetInput(rawInput) {
    if (!rawInput || typeof rawInput !== 'string') return null;
    const trimmed = rawInput.trim();
    if (!trimmed) return null;

    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const urlStr = hasScheme ? trimmed : `https://${trimmed}`;

    let parsed;
    try {
        parsed = new URL(urlStr);
    } catch {
        return null;
    }

    return {
        raw: trimmed,
        url: parsed.toString(),
        hadExplicitScheme: hasScheme,
        hostname: parsed.hostname.toLowerCase(),
        rootDomain: getRootDomain(parsed.hostname),
    };
}

export function canonicalizePageUrl(rawUrl) {
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    parsed.hash = '';
    for (const key of [...parsed.searchParams.keys()]) {
        if (TRACKING_PARAMS.has(key.toLowerCase())) {
            parsed.searchParams.delete(key);
        }
    }
    // Remove trailing slash for non-root paths
    if (parsed.pathname.length > 1) {
        parsed.pathname = parsed.pathname.replace(/\/+$/, '');
    }
    return parsed.toString();
}

export function scoreContactLink(urlObj, anchorText = '') {
    const pathname = urlObj.pathname.toLowerCase();
    if (NON_HTML_EXT_RE.test(pathname)) return -1;
    if (LOW_SIGNAL_PATH_RE.test(pathname)) return -1;

    let bestScore = 0;
    for (const rule of HIGH_SIGNAL_PATH_RULES) {
        if (rule.re.test(pathname)) {
            bestScore = Math.max(bestScore, rule.score);
        }
    }

    const cleanText = String(anchorText || '').replace(/\s+/g, ' ').trim();
    if (cleanText && cleanText.length <= 60) {
        for (const rule of HIGH_SIGNAL_ANCHOR_RULES) {
            if (rule.re.test(cleanText)) {
                bestScore = Math.max(bestScore, rule.score);
            }
        }
    }

    if (bestScore === 0) return 0;

    // Prefer shallow clean URLs over deeply nested paths or query-heavy pages
    const depth = pathname.split('/').filter(Boolean).length;
    if (depth === 1) bestScore += 10;
    else if (depth === 2) bestScore += 5;
    else if (depth >= 4) bestScore -= 15;

    if (urlObj.search) bestScore -= 10;

    return bestScore;
}

export function discoverPriorityLinks(html, baseUrl, siteRootDomain) {
    const $ = load(html || '');
    const candidates = new Map(); // canonicalUrl -> { url, score }
    const baseCanonical = canonicalizePageUrl(baseUrl);

    $('a[href]').each((_, el) => {
        const href = ($(el).attr('href') || '').trim();
        if (!href || href.startsWith('#') || /^(?:mailto|tel|javascript|data):/i.test(href)) {
            return;
        }

        let resolved;
        try {
            resolved = new URL(href, baseUrl);
        } catch {
            return;
        }

        if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;

        // Strictly stay within the same root domain
        if (getRootDomain(resolved.hostname) !== siteRootDomain) return;

        const canonical = canonicalizePageUrl(resolved.toString());
        if (!canonical || canonical === baseCanonical) return;

        const anchorText = $(el).text();
        const score = scoreContactLink(resolved, anchorText);
        if (score <= 0) return;

        const existing = candidates.get(canonical);
        if (!existing || score > existing.score) {
            candidates.set(canonical, { url: canonical, score });
        }
    });

    return [...candidates.values()].sort(
        (a, b) => (b.score - a.score) || a.url.localeCompare(b.url)
    );
}

export async function crawlCompanySite(rawInput, {
    maxPagesPerSite = 5,
    timeoutMs = 15000,
    fetchImpl = fetch,
    lookupImpl = undefined,
    proxyUrl = null,
} = {}) {
    const target = normalizeTargetInput(rawInput);
    if (!target) {
        throw new Error(`Invalid domain or URL: "${rawInput}"`);
    }

    // Crawl homepage first (with http fallback only if user passed bare domain & https transport fails)
    let homeRes;
    try {
        homeRes = await safeFetchHtml(target.url, {
            fetchImpl,
            lookupImpl,
            timeoutMs,
            proxyUrl,
        });
    } catch (err) {
        if (err instanceof SsrfError || target.hadExplicitScheme) {
            throw err;
        }
        // Fallback to http:// for legacy sites without HTTPS
        const httpUrl = target.url.replace(/^https:/i, 'http:');
        homeRes = await safeFetchHtml(httpUrl, {
            fetchImpl,
            lookupImpl,
            timeoutMs,
            proxyUrl,
        });
    }

    const finalHomeUrlObj = new URL(homeRes.finalUrl);
    const siteRootDomain = getRootDomain(finalHomeUrlObj.hostname) || target.rootDomain;
    const pages = [];
    const visited = new Set();

    const homeCanonical = canonicalizePageUrl(homeRes.finalUrl) || homeRes.finalUrl;
    visited.add(homeCanonical);
    pages.push({
        url: homeRes.finalUrl,
        status: homeRes.status,
        headers: homeRes.headers,
        html: homeRes.html,
        isHomepage: true,
    });

    if (maxPagesPerSite <= 1 || !homeRes.html) {
        return {
            input: target.raw,
            rootDomain: siteRootDomain,
            websiteUrl: homeRes.finalUrl,
            pages,
        };
    }

    let candidateLinks = discoverPriorityLinks(homeRes.html, homeRes.finalUrl, siteRootDomain);

    // Smart fallback for SPA homepages with zero discovered contact links
    if (candidateLinks.length === 0) {
        const origin = finalHomeUrlObj.origin;
        candidateLinks = [
            { url: `${origin}/contact`, score: 50 },
            { url: `${origin}/about`, score: 45 },
        ];
    }

    const subpageBudget = Math.max(0, maxPagesPerSite - 1);
    const toVisit = [];
    for (const candidate of candidateLinks) {
        if (toVisit.length >= subpageBudget) break;
        const canonical = canonicalizePageUrl(candidate.url);
        if (!canonical || visited.has(canonical)) continue;
        visited.add(canonical);
        toVisit.push(candidate.url);
    }

    // Fetch prioritized subpages with light concurrency (up to 3 per site)
    const subpageConcurrency = Math.min(3, toVisit.length);
    let idx = 0;

    async function worker() {
        while (idx < toVisit.length) {
            const nextUrl = toVisit[idx];
            idx += 1;
            try {
                const res = await safeFetchHtml(nextUrl, {
                    fetchImpl,
                    lookupImpl,
                    timeoutMs,
                    proxyUrl,
                });
                if (!res.ok || !res.isHtml || !res.html) continue;
                const finalHost = new URL(res.finalUrl).hostname;
                // Ignore redirects that jump outside the same root domain
                if (getRootDomain(finalHost) !== siteRootDomain) continue;
                pages.push({
                    url: res.finalUrl,
                    status: res.status,
                    headers: res.headers,
                    html: res.html,
                    isHomepage: false,
                });
            } catch {
                // Non-fatal on subpage fetch error (404, timeout, SSRF redirect blocked, etc.)
            }
        }
    }

    if (subpageConcurrency > 0) {
        await Promise.all(Array.from({ length: subpageConcurrency }, () => worker()));
    }

    return {
        input: target.raw,
        rootDomain: siteRootDomain,
        websiteUrl: homeRes.finalUrl,
        pages,
    };
}
