/**
 * B2B Store Lead Contact Extractor:
 * Extracts deduplicated contact emails, phone numbers, and verified social profiles
 * from storefront homepages and contact/about/policy pages.
 */

export const SHOPIFY_CONTACT_PATHS = [
    '/pages/contact',
    '/pages/contact-us',
    '/pages/about',
    '/policies/contact-information',
];

export const WOOCOMMERCE_CONTACT_PATHS = [
    '/contact',
    '/contact-us',
    '/about',
    '/about-us',
];

const IGNORED_EMAIL_DOMAINS = new Set([
    'example.com',
    'example.org',
    'example.net',
    'sentry.io',
    'ingest.sentry.io',
    'wixpress.com',
    'wix.com',
    'w3.org',
    'schema.org',
    'shopify.com',
    'myshopify.com',
    'klaviyo.com',
    'gorgias.io',
    'zendesk.com',
    'gravatar.com',
    'googleapis.com',
    'google.com',
    'facebook.com',
    'instagram.com',
    'twitter.com',
    'tiktok.com',
    'cloudflare.com',
    'jsdelivr.net',
    'jquery.com',
    'domain.com',
    'yourdomain.com',
    'email.com',
]);

const IGNORED_EMAIL_EXTENSIONS = /\.(png|jpe?g|gif|svg|webp|ico|avif|css|js|mjs|woff2?|ttf|eot|mp4|webm|pdf|zip)$/i;

const PRIORITY_LOCAL_PREFIXES = [
    'wholesale',
    'partnerships',
    'sales',
    'press',
    'pr',
    'media',
    'business',
    'b2b',
    'hello',
    'hi',
    'contact',
    'info',
    'support',
    'help',
    'care',
    'customerservice',
    'customercare',
    'team',
];

export function decodeCloudflareEmail(hex) {
    const clean = String(hex || '').trim();
    if (!/^[0-9a-f]{4,}$/i.test(clean) || clean.length % 2 !== 0) return null;
    const key = Number.parseInt(clean.slice(0, 2), 16);
    let out = '';
    for (let i = 2; i < clean.length; i += 2) {
        const code = Number.parseInt(clean.slice(i, i + 2), 16) ^ key;
        out += String.fromCharCode(code);
    }
    return out;
}

function isValidBusinessEmail(raw) {
    const email = String(raw || '').trim().toLowerCase();
    if (!email || email.length < 6 || email.length > 120) return false;
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,12}$/.test(email)) return false;
    if (IGNORED_EMAIL_EXTENSIONS.test(email)) return false;

    const [local, domain] = email.split('@');
    if (!local || !domain) return false;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (/^(noreply|no-reply|donotreply|do-not-reply|mailer-daemon|postmaster|test|user|name|yourname|email)$/.test(local)) {
        return false;
    }
    if (/^[0-9a-f]{24,}$/i.test(local)) return false; // hex tracking hashes
    if (IGNORED_EMAIL_DOMAINS.has(domain)) return false;
    for (const ignored of IGNORED_EMAIL_DOMAINS) {
        if (domain.endsWith(`.${ignored}`)) return false;
    }
    return true;
}

export function extractEmailsFromHtml(html = '') {
    const body = String(html || '');
    const found = new Set();

    // 1. Explicit mailto: links
    const mailtoRe = /mailto:([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12})/gi;
    let m;
    while ((m = mailtoRe.exec(body)) !== null) {
        const candidate = m[1].toLowerCase();
        if (isValidBusinessEmail(candidate)) found.add(candidate);
    }

    // 2. Cloudflare obfuscated data-cfemail attributes
    const cfRe = /data-cfemail=["']([0-9a-fA-F]{4,})["']/gi;
    while ((m = cfRe.exec(body)) !== null) {
        const decoded = decodeCloudflareEmail(m[1]);
        if (decoded && isValidBusinessEmail(decoded)) {
            found.add(decoded.toLowerCase());
        }
    }

    // 3. JSON-LD "email" fields
    const jsonEmailRe = /"email"\s*:\s*"(?:mailto:)?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12})"/gi;
    while ((m = jsonEmailRe.exec(body)) !== null) {
        const candidate = m[1].toLowerCase();
        if (isValidBusinessEmail(candidate)) found.add(candidate);
    }

    // 4. Visible text (strip script/style tags first to avoid JS/CSS noise)
    const stripped = body
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ');
    const textEmailRe = /\b([a-zA-Z0-9._%+-]{2,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12})\b/g;
    while ((m = textEmailRe.exec(stripped)) !== null) {
        const candidate = m[1].toLowerCase();
        if (isValidBusinessEmail(candidate)) found.add(candidate);
    }

    return [...found];
}

export function prioritizeEmails(emails = [], storeDomain = '') {
    const baseDomain = String(storeDomain || '').toLowerCase().replace(/^www\./, '');
    const unique = [...new Set(emails.map((e) => String(e).toLowerCase()).filter(isValidBusinessEmail))];

    const scoreEmail = (email) => {
        const [local, domain] = email.split('@');
        let score = 0;
        if (baseDomain && (domain === baseDomain || domain.endsWith(`.${baseDomain}`))) {
            score += 50;
        }
        const prefixIdx = PRIORITY_LOCAL_PREFIXES.indexOf(local);
        if (prefixIdx !== -1) {
            score += 30 - prefixIdx;
        }
        if (/^(privacy|legal|dmca|gdpr|accessibility|abuse|security)$/.test(local)) {
            score -= 20;
        }
        return score;
    };

    return unique.sort((a, b) => scoreEmail(b) - scoreEmail(a) || a.localeCompare(b));
}

function normalizePhone(raw) {
    const cleaned = String(raw || '')
        .replace(/^tel:/i, '')
        .replace(/%20/g, ' ')
        .replace(/[^\d+().\-\s]/g, '')
        .replace(/\s+/g, ' ')
        .trim();

    const digits = cleaned.replace(/\D/g, '');
    if (digits.length < 10 || digits.length > 15) return null;
    // Reject obvious placeholder/repeated numbers (e.g. 0000000000, 1234567890)
    if (/^(\d)\1{7,}$/.test(digits)) return null;
    if (digits === '1234567890' || digits === '0123456789') return null;

    return cleaned;
}

export function extractPhonesFromHtml(html = '') {
    const body = String(html || '');
    const byDigits = new Map();

    const addPhone = (raw) => {
        const norm = normalizePhone(raw);
        if (!norm) return;
        const key = norm.replace(/\D/g, '');
        if (!byDigits.has(key)) {
            byDigits.set(key, norm);
        }
    };

    // 1. tel: links (high precision)
    const telRe = /href=["']tel:([^"']{7,30})["']/gi;
    let m;
    while ((m = telRe.exec(body)) !== null) {
        addPhone(m[1]);
    }

    // 2. JSON-LD "telephone"
    const jsonTelRe = /"telephone"\s*:\s*"([^"]{7,30})"/gi;
    while ((m = jsonTelRe.exec(body)) !== null) {
        addPhone(m[1]);
    }

    // 3. Formatted international / US phone numbers in stripped visible text
    const stripped = body
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ');
    const textPhoneRe = /(?:\+1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}|1-(?:800|888|877|866|855|844|833)-\d{3}-\d{4}/g;
    while ((m = textPhoneRe.exec(stripped)) !== null) {
        addPhone(m[0]);
    }

    return [...byDigits.values()].slice(0, 10);
}

const SOCIAL_MATCHERS = [
    {
        key: 'instagram',
        regex: /https?:\/\/(?:www\.)?instagram\.com\/([a-zA-Z0-9._]{2,40})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set(['p', 'reel', 'reels', 'explore', 'stories', 'accounts', 'share', 'shopify', 'about', 'legal']),
        canonical: (h) => `https://www.instagram.com/${h}`,
    },
    {
        key: 'tiktok',
        regex: /https?:\/\/(?:www\.)?tiktok\.com\/(@[a-zA-Z0-9._]{2,40})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set(['@shopify', '@tiktok']),
        canonical: (h) => `https://www.tiktok.com/${h}`,
    },
    {
        key: 'facebook',
        regex: /https?:\/\/(?:www\.)?facebook\.com\/([a-zA-Z0-9._-]{2,60})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set([
            'sharer', 'sharer.php', 'share', 'share.php', 'tr', 'dialog', 'plugins',
            'events', 'groups', 'watch', 'privacy', 'policies', 'help', 'shopify', 'business', 'login.php',
        ]),
        canonical: (h) => `https://www.facebook.com/${h}`,
    },
    {
        key: 'x',
        regex: /https?:\/\/(?:www\.)?(?:twitter\.com|x\.com)\/([a-zA-Z0-9_]{2,30})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set([
            'intent', 'share', 'home', 'search', 'hashtag', 'i', 'privacy', 'tos', 'shopify', 'widgets',
        ]),
        canonical: (h) => `https://x.com/${h}`,
    },
    {
        key: 'youtube',
        regex: /https?:\/\/(?:www\.)?youtube\.com\/((?:@|channel\/|c\/|user\/)[a-zA-Z0-9._-]{2,60})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set(['@shopify', 'user/shopify']),
        canonical: (h) => `https://www.youtube.com/${h}`,
    },
    {
        key: 'pinterest',
        regex: /https?:\/\/(?:www\.)?pinterest\.com\/([a-zA-Z0-9._-]{2,40})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set(['pin', 'ideas', 'search', 'shopify', 'business']),
        canonical: (h) => `https://www.pinterest.com/${h}`,
    },
    {
        key: 'linkedin',
        regex: /https?:\/\/(?:www\.)?linkedin\.com\/((?:company|in)\/[a-zA-Z0-9._-]{2,60})(?:\/|\?|"|'|\s|$)/gi,
        blockedHandles: new Set(['company/shopify', 'company/linkedin']),
        canonical: (h) => `https://www.linkedin.com/${h}`,
    },
];

export function extractSocialLinksFromHtml(html = '') {
    const body = String(html || '');
    const socialLinks = {
        instagram: null,
        tiktok: null,
        facebook: null,
        x: null,
        youtube: null,
        pinterest: null,
        linkedin: null,
    };

    for (const matcher of SOCIAL_MATCHERS) {
        matcher.regex.lastIndex = 0;
        let m;
        while ((m = matcher.regex.exec(body)) !== null) {
            const handle = m[1].replace(/\/+$/, '');
            const lower = handle.toLowerCase();
            if (matcher.blockedHandles.has(lower)) continue;
            if (lower.endsWith('.js') || lower.endsWith('.css') || lower.endsWith('.php')) continue;
            socialLinks[matcher.key] = matcher.canonical(handle);
            break;
        }
    }

    return socialLinks;
}

export function mergeContacts(pages = [], storeDomain = '') {
    const allEmails = [];
    const allPhones = [];
    const socialLinks = {
        instagram: null,
        tiktok: null,
        facebook: null,
        x: null,
        youtube: null,
        pinterest: null,
        linkedin: null,
    };

    for (const html of pages) {
        if (!html) continue;
        allEmails.push(...extractEmailsFromHtml(html));
        allPhones.push(...extractPhonesFromHtml(html));
        const pageSocials = extractSocialLinksFromHtml(html);
        for (const [k, v] of Object.entries(pageSocials)) {
            if (!socialLinks[k] && v) {
                socialLinks[k] = v;
            }
        }
    }

    const emails = prioritizeEmails(allEmails, storeDomain).slice(0, 15);
    const seenPhoneDigits = new Set();
    const phones = [];
    for (const phone of allPhones) {
        const key = phone.replace(/\D/g, '');
        if (!seenPhoneDigits.has(key)) {
            seenPhoneDigits.add(key);
            phones.push(phone);
        }
    }

    return {
        primaryEmail: emails[0] || null,
        emails,
        phones: phones.slice(0, 10),
        socialLinks,
    };
}
