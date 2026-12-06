import { load } from 'cheerio';
import { isDisposableDomain } from './dns_verifier.js';

const ASSET_EXTENSIONS = new Set([
    'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'bmp', 'avif', 'tif', 'tiff',
    'css', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'map',
    'woff', 'woff2', 'ttf', 'eot', 'otf',
    'mp4', 'mp3', 'wav', 'avi', 'mov', 'webm', 'ogg',
    'pdf', 'zip', 'gz', 'tar', 'rar', '7z',
    'json', 'xml', 'yaml', 'yml', 'wasm', 'txt',
]);

const JUNK_EMAIL_DOMAINS = new Set([
    'example.com',
    'example.org',
    'example.net',
    'test.com',
    'domain.com',
    'yourdomain.com',
    'yourcompany.com',
    'company.com',
    'email.com',
    'mysite.com',
    'website.com',
    'placeholder.com',
    'sentry.io',
    'wixpress.com',
    'schema.org',
    'w3.org',
    'localhost',
    'invalid',
    'local',
    'test',
]);

const JUNK_DOMAIN_SUFFIXES = [
    '.sentry.io',
    '.wixpress.com',
    '.example.com',
    '.example.org',
    '.example.net',
];

const PLACEHOLDER_EMAILS = new Set([
    'john@doe.com',
    'jane@doe.com',
    'user@domain.com',
    'name@domain.com',
    'your@email.com',
    'email@domain.com',
    'you@company.com',
    'name@company.com',
    'info@domain.com',
]);

const SALES_LOCAL_PATTERNS = new Set([
    'sales', 'bd', 'bizdev', 'business', 'partnerships', 'partners', 'partner',
    'enterprise', 'growth', 'revenue', 'deals', 'commercial', 'accounts',
    'account', 'quotes', 'rfq', 'licensing', 'demo', 'newbusiness', 'outbound',
]);

const SUPPORT_LOCAL_PATTERNS = new Set([
    'support', 'help', 'helpdesk', 'care', 'service', 'customerservice',
    'customersupport', 'cs', 'success', 'tech', 'it', 'ops', 'billing',
    'refunds', 'returns', 'security', 'abuse', 'postmaster', 'webmaster',
    'admin', 'noreply', 'no-reply', 'donotreply', 'do-not-reply',
    'mailer-daemon', 'notifications', 'alerts', 'privacy', 'gdpr', 'dpo',
    'legal', 'compliance', 'dmca', 'trust', 'unsubscribe', 'bounce',
]);

const NOREPLY_LOCAL_PATTERNS = new Set([
    'noreply', 'no-reply', 'donotreply', 'do-not-reply', 'mailer-daemon',
    'notifications', 'alerts', 'abuse', 'postmaster', 'unsubscribe', 'bounce',
]);

const PRESS_LOCAL_PATTERNS = new Set([
    'press', 'media', 'pr', 'news', 'newsroom', 'communications', 'comms',
    'editorial', 'marketing', 'brand', 'events', 'ir', 'investors',
]);

const GENERAL_LOCAL_PATTERNS = new Set([
    'info', 'hello', 'hi', 'hey', 'contact', 'contactus', 'contact-us',
    'office', 'team', 'hq', 'mail', 'enquiries', 'inquiries', 'inquiry',
    'general', 'welcome', 'connect', 'ask', 'jobs', 'careers', 'hr',
    'recruiting', 'talent', 'people', 'feedback', 'desk', 'reception',
    'frontdesk', 'impressum', 'imprint', 'getintouch',
]);

const TWO_PART_PUBLIC_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'co.nz', 'org.nz', 'net.nz',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
    'com.br', 'net.br', 'org.br', 'gov.br',
    'co.in', 'org.in', 'net.in', 'ac.in', 'gov.in',
    'com.sg', 'org.sg', 'edu.sg',
    'com.hk', 'org.hk', 'edu.hk',
    'com.tw', 'org.tw', 'edu.tw',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn',
    'co.za', 'org.za', 'net.za',
    'com.mx', 'org.mx',
    'co.kr', 'or.kr',
    'co.il', 'org.il',
    'com.tr', 'org.tr',
    'com.ar', 'com.co', 'com.pe', 'com.my', 'com.ph', 'com.vn', 'com.ua',
]);

export function getRootDomain(hostname) {
    if (!hostname || typeof hostname !== 'string') return '';
    const cleaned = hostname.toLowerCase().trim().replace(/\.$/, '').replace(/^www\./, '');
    const parts = cleaned.split('.').filter(Boolean);
    if (parts.length <= 2) return cleaned;
    const lastTwo = parts.slice(-2).join('.');
    if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
        return parts.slice(-3).join('.');
    }
    return lastTwo;
}

export function decodeCloudflareEmail(hex) {
    if (!hex || typeof hex !== 'string' || hex.length < 4 || hex.length % 2 !== 0) return null;
    if (!/^[0-9a-fA-F]+$/.test(hex)) return null;
    const key = parseInt(hex.slice(0, 2), 16);
    let out = '';
    for (let i = 2; i < hex.length; i += 2) {
        const charCode = parseInt(hex.slice(i, i + 2), 16) ^ key;
        out += String.fromCharCode(charCode);
    }
    return out;
}

export function cleanAndValidateEmail(raw) {
    if (!raw || typeof raw !== 'string') return null;
    let email = raw.trim();

    // Decode URI-encoded %40 etc.
    try {
        if (email.includes('%')) {
            email = decodeURIComponent(email);
        }
    } catch {
        // Keep original string if malformed percent-encoding
    }

    email = email
        .replace(/^mailto:/i, '')
        .split(/[?#]/)[0]
        .trim()
        .replace(/^[<("'`[\s]+/, '')
        .replace(/[>)"'`.,;:!?\s]+$/, '')
        .toLowerCase();

    if (!email || email.length > 254) return null;
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}$/.test(email)) return null;

    const [localPart, domain] = email.split('@');
    if (!localPart || !domain) return null;
    if (localPart.length > 64 || domain.length > 253) return null;
    if (localPart.startsWith('.') || localPart.endsWith('.') || localPart.includes('..')) return null;
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return null;
    if (domain.startsWith('-') || domain.endsWith('-')) return null;

    const tld = domain.split('.').pop();
    if (!tld || ASSET_EXTENSIONS.has(tld)) return null;

    // Filter out asset/retina filenames like logo@2x.png or chunk@1.0.0.js
    if (/^\d+x\./i.test(domain)) return null;

    // Filter junk / placeholder / error-tracker domains
    if (JUNK_EMAIL_DOMAINS.has(domain)) return null;
    if (JUNK_DOMAIN_SUFFIXES.some((suffix) => domain.endsWith(suffix))) return null;
    if (PLACEHOLDER_EMAILS.has(email)) return null;

    // Filter Sentry DSN / UUID hex local parts (e.g. 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c@...)
    if (/^[0-9a-f]{24,}$/i.test(localPart)) return null;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(localPart)) return null;

    return email;
}

export function classifyEmail(email) {
    const normalized = String(email || '').toLowerCase().trim();
    const atIdx = normalized.indexOf('@');
    if (atIdx === -1) return 'general';

    const rawLocal = normalized.slice(0, atIdx);
    const domain = normalized.slice(atIdx + 1);

    if (isDisposableDomain(domain)) return 'disposable';

    // Normalize plus-addressing (sales+web@acme.com -> sales)
    const baseLocal = rawLocal.split('+')[0];
    const compactLocal = baseLocal.replace(/[._-]/g, '');

    if (SALES_LOCAL_PATTERNS.has(baseLocal) || SALES_LOCAL_PATTERNS.has(compactLocal)) {
        return 'sales';
    }
    if (SUPPORT_LOCAL_PATTERNS.has(baseLocal) || SUPPORT_LOCAL_PATTERNS.has(compactLocal)) {
        return 'support';
    }
    if (PRESS_LOCAL_PATTERNS.has(baseLocal) || PRESS_LOCAL_PATTERNS.has(compactLocal)) {
        return 'press';
    }
    if (GENERAL_LOCAL_PATTERNS.has(baseLocal) || GENERAL_LOCAL_PATTERNS.has(compactLocal)) {
        return 'general';
    }

    // Prefix heuristics for compound role addresses like sales-us@, support-eu@, press-office@
    if (/^(sales|bizdev|partnerships|enterprise|deals)[._-]/.test(baseLocal)) return 'sales';
    if (/^(support|help|billing|security|privacy|legal|noreply|no-reply)[._-]/.test(baseLocal)) return 'support';
    if (/^(press|media|pr|marketing|investors)[._-]/.test(baseLocal)) return 'press';
    if (/^(info|hello|contact|office|careers|jobs|hr|team)[._-]/.test(baseLocal)) return 'general';

    return 'personal_likely';
}

export function scoreEmail({
    email,
    category,
    source = 'text',
    deliverabilityStatus = 'skipped',
}, siteRootDomain = '') {
    const localPart = String(email || '').split('@')[0].split('+')[0].toLowerCase();
    const emailDomain = String(email || '').split('@')[1] || '';

    let score;
    switch (category) {
        case 'sales':
            score = 95;
            break;
        case 'personal_likely':
            score = 90;
            break;
        case 'general':
            score = 80;
            break;
        case 'press':
            score = 65;
            break;
        case 'support':
            score = NOREPLY_LOCAL_PATTERNS.has(localPart) ? 15 : 50;
            break;
        case 'disposable':
            score = 5;
            break;
        default:
            score = 40;
    }

    if (siteRootDomain && getRootDomain(emailDomain) === getRootDomain(siteRootDomain)) {
        score += 15;
    }

    if (source === 'mailto' || source === 'json_ld') {
        score += 5;
    }

    if (deliverabilityStatus === 'valid_mx') {
        score += 20;
    } else if (deliverabilityStatus === 'no_mx') {
        score -= 40;
    } else if (deliverabilityStatus === 'disposable') {
        score -= 50;
    }

    return score;
}

const STANDARD_EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}/g;

// Matches obfuscated emails like:
//   "alice [at] acme [dot] com"
//   "sales(at)company.co.uk"
//   "contact {at} example-corp (dot) io"
//   "hello AT acme DOT com"
// Note: literal '.' requires no whitespace around it so sentence-ending periods (e.g. "io. Press") aren't swallowed.
const OBFUSCATED_EMAIL_RE = /\b([a-zA-Z0-9._%+-]{1,64})\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\s+AT\s+)\s*([a-zA-Z0-9-]+(?:(?:\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\s+DOT\s+)\s*|\.)[a-zA-Z0-9-]+)+)\b/g;

export function extractObfuscatedEmailsFromText(text) {
    if (!text) return [];
    const results = [];
    OBFUSCATED_EMAIL_RE.lastIndex = 0;
    let match;
    while ((match = OBFUSCATED_EMAIL_RE.exec(text)) !== null) {
        const local = match[1].trim();
        const rawDomain = match[2]
            .replace(/\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\s+DOT\s+)\s*/gi, '.')
            .replace(/\s*\.\s*/g, '.')
            .trim();
        const candidate = `${local}@${rawDomain}`;
        const cleaned = cleanAndValidateEmail(candidate);
        if (cleaned) {
            results.push(cleaned);
        }
    }
    return results;
}

export function cleanAndValidatePhone(raw, { strictFormatting = false } = {}) {
    if (!raw || typeof raw !== 'string') return null;
    let s = raw
        .replace(/^tel:/i, '')
        .split(/[?;]/)[0]
        .trim();

    if (!s || s.length > 32) return null;

    // Reject ISO dates (YYYY-MM-DD, DD/MM/YYYY) or year ranges (2020-2026)
    if (/^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$/.test(s)) return null;
    if (/^(19|20)\d{2}\s*[-–]\s*(19|20)\d{2}$/.test(s)) return null;
    // Reject version strings like 1.2.3.4 or decimals
    if (/^\d+\.\d+\.\d+/.test(s)) return null;

    // Must only contain phone-safe characters
    if (!/^[+\d\s().\-/]+$/.test(s)) return null;

    const hasPlus = s.startsWith('+');
    const digits = s.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) return null;

    // Reject repeated single digit or trivial sequences
    if (/^(\d)\1{6,}$/.test(digits)) return null;
    if (digits === '1234567' || digits === '12345678' || digits === '123456789' || digits === '1234567890') {
        return null;
    }

    if (strictFormatting) {
        // Text-extracted phones must either start with '+' (international) with >= 10 digits,
        // or have area-code parentheses like (415) 555-0199, or 3+ dash/space groups like 415-555-0199.
        const hasParens = /\(\d{2,5}\)/.test(s);
        const separatorGroups = s.replace(/^\+/, '').split(/[\s.\-/]+/).filter(Boolean);
        const looksFormatted = (hasPlus && digits.length >= 10 && separatorGroups.length >= 2)
            || (hasParens && digits.length >= 10)
            || (separatorGroups.length >= 3 && digits.length >= 10 && digits.length <= 13);
        if (!looksFormatted) return null;
    }

    const display = s.replace(/\s+/g, ' ').trim();
    const canonical = `${hasPlus ? '+' : ''}${digits}`;
    return { display, canonical };
}

const TEXT_PHONE_RE = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,5}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?:[\s.-]\d{1,4})?(?!\d)/g;

const SOCIAL_PLATFORMS = [
    {
        key: 'linkedin',
        hosts: ['linkedin.com'],
        ignorePaths: ['/sharearticle', '/sharing/', '/feed', '/login', '/signup', '/jobs', '/legal', '/help'],
        preferredPrefix: '/company/',
    },
    {
        key: 'twitter_x',
        hosts: ['twitter.com', 'x.com'],
        ignorePaths: ['/intent/', '/share', '/home', '/login', '/signup', '/search', '/hashtag/', '/i/', '/privacy', '/tos'],
        preferredPrefix: null,
    },
    {
        key: 'github',
        hosts: ['github.com'],
        ignorePaths: ['/login', '/signup', '/features', '/pricing', '/enterprise', '/marketplace', '/explore', '/topics', '/site/', '/about'],
        preferredPrefix: null,
    },
    {
        key: 'facebook',
        hosts: ['facebook.com', 'fb.com'],
        ignorePaths: ['/sharer', '/share', '/dialog/', '/login', '/policies', '/privacy', '/help', '/tr', '/plugins/'],
        preferredPrefix: null,
    },
    {
        key: 'instagram',
        hosts: ['instagram.com'],
        ignorePaths: ['/accounts/', '/explore/', '/p/', '/reel/', '/stories/', '/legal/', '/about/'],
        preferredPrefix: null,
    },
    {
        key: 'youtube',
        hosts: ['youtube.com', 'youtu.be'],
        ignorePaths: ['/watch', '/embed/', '/shorts/', '/results', '/feed/', '/account', '/t/', '/about/'],
        preferredPrefix: '/@',
    },
    {
        key: 'tiktok',
        hosts: ['tiktok.com'],
        ignorePaths: ['/login', '/signup', '/explore', '/legal/', '/tag/', '/music/'],
        preferredPrefix: '/@',
    },
];

export function classifySocialUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return null;
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

    const host = parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/^m\./, '');
    const pathname = parsed.pathname.replace(/\/+$/, '');
    const lowerPath = pathname.toLowerCase();

    if (!pathname || pathname === '/') return null;

    for (const platform of SOCIAL_PLATFORMS) {
        const hostMatch = platform.hosts.some((h) => host === h || host.endsWith(`.${h}`));
        if (!hostMatch) continue;

        if (platform.ignorePaths.some((p) => lowerPath === p || lowerPath.startsWith(p))) {
            return null;
        }

        // Normalize URL (strip tracking params & hash)
        const cleanUrl = `https://${parsed.hostname.toLowerCase()}${pathname}`;
        let priority = 50;
        if (platform.preferredPrefix && lowerPath.startsWith(platform.preferredPrefix)) {
            priority = 100;
        } else if (platform.key === 'linkedin' && lowerPath.startsWith('/school/')) {
            priority = 80;
        } else if (platform.key === 'linkedin' && lowerPath.startsWith('/in/')) {
            priority = 40;
        } else if (platform.key === 'github') {
            // Org/user profile (/orgname) preferred over deep repo path (/org/repo/issues/1)
            const segments = pathname.split('/').filter(Boolean);
            priority = segments.length === 1 ? 100 : (segments.length === 2 ? 60 : 30);
        } else if (platform.key === 'youtube') {
            if (lowerPath.startsWith('/@') || lowerPath.startsWith('/channel/') || lowerPath.startsWith('/c/')) {
                priority = 100;
            }
        }

        return {
            platform: platform.key,
            url: cleanUrl,
            priority,
        };
    }

    return null;
}

function formatPostalAddress(addr) {
    if (!addr) return null;
    if (typeof addr === 'string') return addr.replace(/\s+/g, ' ').trim() || null;
    if (typeof addr !== 'object') return null;

    const parts = [
        addr.streetAddress,
        addr.addressLocality,
        addr.addressRegion,
        addr.postalCode,
        typeof addr.addressCountry === 'object' ? addr.addressCountry.name : addr.addressCountry,
    ]
        .map((p) => (typeof p === 'string' ? p.replace(/\s+/g, ' ').trim() : ''))
        .filter(Boolean);

    return parts.length > 0 ? parts.join(', ') : null;
}

function extractLogoUrl(logo, baseUrl) {
    const candidate = typeof logo === 'string'
        ? logo
        : (logo && typeof logo === 'object' ? (logo.url || logo.contentUrl) : null);
    if (!candidate || typeof candidate !== 'string') return null;
    try {
        return new URL(candidate, baseUrl).toString();
    } catch {
        return null;
    }
}

function walkJsonLdNode(node, ctx, baseUrl) {
    if (!node) return;
    if (Array.isArray(node)) {
        for (const item of node) walkJsonLdNode(item, ctx, baseUrl);
        return;
    }
    if (typeof node !== 'object') return;

    if (Array.isArray(node['@graph'])) {
        walkJsonLdNode(node['@graph'], ctx, baseUrl);
    }

    const rawTypes = Array.isArray(node['@type']) ? node['@type'] : [node['@type']];
    const types = rawTypes.filter(Boolean).map((t) => String(t).toLowerCase());
    const isOrg = types.some((t) =>
        t.includes('organization')
        || t.includes('corporation')
        || t.includes('localbusiness')
        || t.includes('company')
        || t === 'ngo'
    );
    const isWebsite = types.includes('website');

    if (node.email) {
        const list = Array.isArray(node.email) ? node.email : [node.email];
        for (const e of list) {
            if (typeof e === 'string') ctx.emails.push({ raw: e, source: 'json_ld' });
        }
    }

    if (node.telephone) {
        const list = Array.isArray(node.telephone) ? node.telephone : [node.telephone];
        for (const t of list) {
            if (typeof t === 'string') ctx.phones.push({ raw: t, strict: false });
        }
    }

    if (node.contactPoint) {
        walkJsonLdNode(node.contactPoint, ctx, baseUrl);
    }

    if (node.sameAs) {
        const list = Array.isArray(node.sameAs) ? node.sameAs : [node.sameAs];
        for (const link of list) {
            if (typeof link === 'string') {
                ctx.sameAs.add(link.trim());
            }
        }
    }

    if (isOrg || isWebsite) {
        // Prefer Organization metadata over generic WebSite metadata
        const priority = isOrg ? 2 : 1;
        if (typeof node.name === 'string' && node.name.trim() && priority >= ctx.orgNamePriority) {
            ctx.org.name = node.name.trim();
            ctx.orgNamePriority = priority;
        }
        if (typeof node.description === 'string' && node.description.trim() && priority >= ctx.orgDescPriority) {
            ctx.org.description = node.description.replace(/\s+/g, ' ').trim();
            ctx.orgDescPriority = priority;
        }
        const logoUrl = extractLogoUrl(node.logo, baseUrl);
        if (logoUrl && priority >= ctx.orgLogoPriority) {
            ctx.org.logo = logoUrl;
            ctx.orgLogoPriority = priority;
        }
        if (node.address && !ctx.org.address) {
            const formatted = formatPostalAddress(
                Array.isArray(node.address) ? node.address[0] : node.address
            );
            if (formatted) ctx.org.address = formatted;
        }
    }

    // Recurse into nested publisher/author/founder/parentOrganization if present
    for (const nestedKey of ['publisher', 'parentOrganization', 'department', 'subOrganization', 'founder']) {
        if (node[nestedKey] && typeof node[nestedKey] === 'object') {
            walkJsonLdNode(node[nestedKey], ctx, baseUrl);
        }
    }
}

export function extractContactsFromHtml(html, pageUrl = 'https://example.com/') {
    const $ = load(html || '');

    const rawEmails = []; // { email, source }
    const rawPhones = []; // { raw, strict }
    const socialCandidates = []; // { platform, url, priority }
    const sameAsSet = new Set();

    const jsonLdCtx = {
        emails: [],
        phones: [],
        sameAs: sameAsSet,
        org: {
            name: null,
            description: null,
            logo: null,
            address: null,
        },
        orgNamePriority: 0,
        orgDescPriority: 0,
        orgLogoPriority: 0,
    };

    // 1. JSON-LD extraction
    $('script[type="application/ld+json"]').each((_, el) => {
        const text = $(el).html();
        if (!text || !text.trim()) return;
        try {
            const parsed = JSON.parse(text);
            walkJsonLdNode(parsed, jsonLdCtx, pageUrl);
        } catch {
            // Ignore malformed JSON-LD blocks
        }
    });

    for (const item of jsonLdCtx.emails) {
        const cleaned = cleanAndValidateEmail(item.raw);
        if (cleaned) rawEmails.push({ email: cleaned, source: 'json_ld' });
    }
    for (const item of jsonLdCtx.phones) {
        rawPhones.push(item);
    }
    for (const link of sameAsSet) {
        const social = classifySocialUrl(link);
        if (social) socialCandidates.push(social);
    }

    // 2. Links: mailto:, tel:, social URLs
    $('a[href]').each((_, el) => {
        const href = ($(el).attr('href') || '').trim();
        if (!href) return;

        if (/^mailto:/i.test(href)) {
            const addrPart = href.replace(/^mailto:/i, '').split('?')[0];
            for (const part of addrPart.split(/[,;]/)) {
                const cleaned = cleanAndValidateEmail(part);
                if (cleaned) rawEmails.push({ email: cleaned, source: 'mailto' });
            }
            return;
        }

        if (/^tel:/i.test(href)) {
            rawPhones.push({ raw: href, strict: false });
            return;
        }

        let resolvedHref;
        try {
            resolvedHref = new URL(href, pageUrl).toString();
        } catch {
            return;
        }
        const social = classifySocialUrl(resolvedHref);
        if (social) {
            socialCandidates.push(social);
        }
    });

    // 3. Cloudflare email obfuscation & data-email attributes
    $('[data-cfemail]').each((_, el) => {
        const hex = $(el).attr('data-cfemail');
        const decoded = decodeCloudflareEmail(hex);
        const cleaned = cleanAndValidateEmail(decoded);
        if (cleaned) rawEmails.push({ email: cleaned, source: 'cfemail' });
    });

    $('[data-email], [data-mail]').each((_, el) => {
        const val = $(el).attr('data-email') || $(el).attr('data-mail');
        const cleaned = cleanAndValidateEmail(val);
        if (cleaned) rawEmails.push({ email: cleaned, source: 'data_attr' });
    });

    // 4. Meta & HTML fallback org metadata
    const ogSiteName = $('meta[property="og:site_name"]').attr('content')?.trim() || null;
    const pageTitle = $('title').first().text().replace(/\s+/g, ' ').trim() || null;
    const metaDesc = $('meta[name="description"]').attr('content')?.replace(/\s+/g, ' ').trim()
        || $('meta[property="og:description"]').attr('content')?.replace(/\s+/g, ' ').trim()
        || null;
    const ogImage = $('meta[property="og:image"]').attr('content')?.trim() || null;
    const addressTagText = $('address').first().text().replace(/\s+/g, ' ').trim() || null;

    const company = {
        name: jsonLdCtx.org.name || ogSiteName || (pageTitle ? pageTitle.split(/\s*[|–—-]\s*/)[0].trim() : null),
        description: jsonLdCtx.org.description || metaDesc || null,
        logo: jsonLdCtx.org.logo || (ogImage ? extractLogoUrl(ogImage, pageUrl) : null),
        address: jsonLdCtx.org.address || (addressTagText && addressTagText.length <= 240 ? addressTagText : null),
        sameAs: [...sameAsSet],
    };

    // 5. Visible text extraction (strip scripts, styles, SVGs, templates)
    $('script, style, noscript, svg, template, iframe').remove();
    // Insert spaces around block elements so adjacent text nodes don't fuse emails/phones
    $('br, p, div, li, td, th, tr, span, a, h1, h2, h3, h4, h5, h6, section, footer, header').after(' ');
    const visibleText = $('body').length ? $('body').text() : $.text();

    // Standard emails in visible text
    const standardMatches = visibleText.match(STANDARD_EMAIL_RE) || [];
    for (const candidate of standardMatches) {
        const cleaned = cleanAndValidateEmail(candidate);
        if (cleaned) rawEmails.push({ email: cleaned, source: 'text' });
    }

    // Obfuscated emails in visible text
    const obfuscatedMatches = extractObfuscatedEmailsFromText(visibleText);
    for (const cleaned of obfuscatedMatches) {
        rawEmails.push({ email: cleaned, source: 'obfuscated' });
    }

    // Phones in visible text (strict formatting)
    const phoneMatches = visibleText.match(TEXT_PHONE_RE) || [];
    for (const match of phoneMatches) {
        rawPhones.push({ raw: match, strict: true });
    }

    // Deduplicate emails keeping highest-priority source
    const sourceRank = { mailto: 4, json_ld: 3, cfemail: 3, data_attr: 2, obfuscated: 2, text: 1 };
    const emailMap = new Map();
    for (const entry of rawEmails) {
        const existing = emailMap.get(entry.email);
        if (!existing || (sourceRank[entry.source] || 0) > (sourceRank[existing.source] || 0)) {
            emailMap.set(entry.email, entry);
        }
    }

    // Deduplicate phones by canonical digits
    const phoneMap = new Map();
    for (const item of rawPhones) {
        const parsed = cleanAndValidatePhone(item.raw, { strictFormatting: item.strict });
        if (!parsed) continue;
        if (!phoneMap.has(parsed.canonical)) {
            phoneMap.set(parsed.canonical, parsed.display);
        }
    }

    // Deduplicate socials
    const socialMap = new Map(); // url -> { platform, url, priority }
    for (const item of socialCandidates) {
        const key = item.url.toLowerCase();
        const existing = socialMap.get(key);
        if (!existing || item.priority > existing.priority) {
            socialMap.set(key, item);
        }
    }

    return {
        emails: [...emailMap.values()],
        phones: [...phoneMap.values()],
        socialCandidates: [...socialMap.values()],
        company,
    };
}

export function mergeSocialCandidates(candidates = []) {
    const byPlatform = {
        linkedin: [],
        twitter_x: [],
        github: [],
        facebook: [],
        instagram: [],
        youtube: [],
        tiktok: [],
    };
    const seen = new Set();

    for (const item of candidates) {
        if (!item || !item.platform || !item.url || !(item.platform in byPlatform)) continue;
        const key = item.url.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        byPlatform[item.platform].push(item);
    }

    const socialLinks = {};
    const socialProfiles = [];

    for (const [platform, list] of Object.entries(byPlatform)) {
        list.sort((a, b) => (b.priority - a.priority) || a.url.localeCompare(b.url));
        socialLinks[platform] = list.length > 0 ? list[0].url : null;
        for (const entry of list) {
            socialProfiles.push(entry.url);
        }
    }

    return { socialLinks, socialProfiles };
}
