import * as dnsPromises from 'node:dns/promises';

export const DISPOSABLE_EMAIL_DOMAINS = new Set([
    '10minutemail.com',
    '10minutemail.net',
    'burnermail.io',
    'discard.email',
    'dispostable.com',
    'emailondeck.com',
    'fakeinbox.com',
    'getairmail.com',
    'getnada.com',
    'guerrillamail.biz',
    'guerrillamail.com',
    'guerrillamail.de',
    'guerrillamail.info',
    'guerrillamail.net',
    'guerrillamail.org',
    'guerrillamailblock.com',
    'harakirimail.com',
    'inboxbear.com',
    'mailcatch.com',
    'maildrop.cc',
    'mailinator.com',
    'mailinator.net',
    'mailnesia.com',
    'mintemail.com',
    'mohmal.com',
    'mytemp.email',
    'sharklasers.com',
    'spam4.me',
    'spamgourmet.com',
    'temp-mail.io',
    'temp-mail.org',
    'tempail.com',
    'tempmail.com',
    'tempmail.net',
    'tempmailo.com',
    'throwaway.email',
    'throwawaymail.com',
    'trashmail.com',
    'trashmail.de',
    'trashmail.net',
    'yopmail.com',
    'yopmail.fr',
    'yopmail.net',
]);

const MAIL_PROVIDER_RULES = [
    {
        provider: 'Google Workspace',
        patterns: [
            /(^|\.)aspmx\.l\.google\.com$/i,
            /(^|\.)google\.com$/i,
            /(^|\.)googlemail\.com$/i,
            /^smtp\.google\.com$/i,
        ],
    },
    {
        provider: 'Microsoft 365',
        patterns: [
            /(^|\.)mail\.protection\.outlook\.com$/i,
            /(^|\.)protection\.outlook\.com$/i,
            /(^|\.)outlook\.com$/i,
            /(^|\.)office365\.us$/i,
        ],
    },
    {
        provider: 'Proofpoint',
        patterns: [
            /(^|\.)pphosted\.com$/i,
            /(^|\.)ppe-hosted\.com$/i,
            /(^|\.)proofpoint\.com$/i,
        ],
    },
    {
        provider: 'Mimecast',
        patterns: [
            /(^|\.)mimecast\.com$/i,
            /(^|\.)mimecast-offshore\.com$/i,
        ],
    },
    {
        provider: 'Zoho',
        patterns: [
            /(^|\.)zoho\.com$/i,
            /(^|\.)zoho\.eu$/i,
            /(^|\.)zoho\.in$/i,
            /(^|\.)zohomail\.com$/i,
        ],
    },
    {
        provider: 'Fastmail',
        patterns: [
            /(^|\.)messagingengine\.com$/i,
            /(^|\.)fastmail\.com$/i,
        ],
    },
    {
        provider: 'Proton Mail',
        patterns: [
            /(^|\.)protonmail\.ch$/i,
            /(^|\.)proton\.me$/i,
        ],
    },
    {
        provider: 'Amazon SES',
        patterns: [
            /(^|\.)amazonaws\.com$/i,
            /^inbound-smtp\./i,
        ],
    },
    {
        provider: 'Mailgun',
        patterns: [/(^|\.)mailgun\.org$/i],
    },
    {
        provider: 'SendGrid',
        patterns: [/(^|\.)sendgrid\.net$/i],
    },
    {
        provider: 'Cloudflare Email Routing',
        patterns: [/(^|\.)mx\.cloudflare\.net$/i],
    },
    {
        provider: 'Barracuda',
        patterns: [/(^|\.)barracudanetworks\.com$/i],
    },
    {
        provider: 'Cisco Secure Email',
        patterns: [/(^|\.)iphmx\.com$/i],
    },
    {
        provider: 'GoDaddy',
        patterns: [/(^|\.)secureserver\.net$/i],
    },
    {
        provider: 'Namecheap',
        patterns: [
            /(^|\.)registrar-servers\.com$/i,
            /(^|\.)privateemail\.com$/i,
        ],
    },
    {
        provider: 'ImprovMX',
        patterns: [/(^|\.)improvmx\.com$/i],
    },
    {
        provider: 'Forward Email',
        patterns: [/(^|\.)forwardemail\.net$/i],
    },
    {
        provider: 'Yahoo Mail',
        patterns: [/(^|\.)yahoodns\.net$/i],
    },
    {
        provider: 'Apple iCloud Mail',
        patterns: [/(^|\.)mail\.icloud\.com$/i],
    },
    {
        provider: 'Migadu',
        patterns: [/(^|\.)migadu\.com$/i],
    },
    {
        provider: 'HEY',
        patterns: [/(^|\.)hey\.com$/i],
    },
];

export function isDisposableDomain(domain) {
    if (!domain || typeof domain !== 'string') return false;
    const normalized = domain.toLowerCase().trim().replace(/\.$/, '');
    if (DISPOSABLE_EMAIL_DOMAINS.has(normalized)) return true;
    // Check parent suffix for disposable subdomains
    const parts = normalized.split('.');
    if (parts.length > 2) {
        const lastTwo = parts.slice(-2).join('.');
        if (DISPOSABLE_EMAIL_DOMAINS.has(lastTwo)) return true;
    }
    return false;
}

export function identifyMailProvider(mxHosts = []) {
    if (!Array.isArray(mxHosts) || mxHosts.length === 0) return null;
    const cleaned = mxHosts
        .map((h) => String(h || '').toLowerCase().trim().replace(/\.$/, ''))
        .filter((h) => h.length > 0);
    if (cleaned.length === 0) return null;

    for (const host of cleaned) {
        for (const rule of MAIL_PROVIDER_RULES) {
            if (rule.patterns.some((re) => re.test(host))) {
                return rule.provider;
            }
        }
    }
    return 'Custom';
}

function withTimeout(promise, ms) {
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const err = new Error(`DNS query timed out after ${ms}ms`);
            err.code = 'ETIMEOUT';
            reject(err);
        }, ms);
    });
    return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function flattenTxtRecords(records) {
    if (!Array.isArray(records)) return [];
    return records
        .map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks || '')))
        .map((s) => s.trim())
        .filter(Boolean);
}

const NO_RECORD_DNS_CODES = new Set([
    'ENODATA',
    'ENOTFOUND',
    'NODATA',
    'NXDOMAIN',
]);

export function createDnsVerifier({
    dnsImpl = dnsPromises,
    timeoutMs = 5000,
    enabled = true,
} = {}) {
    const cache = new Map();

    async function verifyDomain(rawDomain) {
        const domain = String(rawDomain || '').toLowerCase().trim().replace(/\.$/, '');
        if (!domain) {
            return {
                domain: '',
                deliverabilityStatus: 'no_mx',
                mailProvider: null,
                mxValid: false,
                mxHosts: [],
                hasSpf: false,
                spfRecord: null,
                hasDmarc: false,
                dmarcRecord: null,
            };
        }

        if (cache.has(domain)) {
            return cache.get(domain);
        }

        if (isDisposableDomain(domain)) {
            const disposableResult = {
                domain,
                deliverabilityStatus: 'disposable',
                mailProvider: 'Disposable',
                mxValid: false,
                mxHosts: [],
                hasSpf: false,
                spfRecord: null,
                hasDmarc: false,
                dmarcRecord: null,
            };
            cache.set(domain, disposableResult);
            return disposableResult;
        }

        if (!enabled) {
            const skippedResult = {
                domain,
                deliverabilityStatus: 'skipped',
                mailProvider: null,
                mxValid: null,
                mxHosts: [],
                hasSpf: null,
                spfRecord: null,
                hasDmarc: null,
                dmarcRecord: null,
            };
            cache.set(domain, skippedResult);
            return skippedResult;
        }

        const promise = (async () => {
            const [mxSettled, spfSettled, dmarcSettled] = await Promise.allSettled([
                withTimeout(dnsImpl.resolveMx(domain), timeoutMs),
                withTimeout(dnsImpl.resolveTxt(domain), timeoutMs),
                withTimeout(dnsImpl.resolveTxt(`_dmarc.${domain}`), timeoutMs),
            ]);

            let mxHosts = [];
            let mxTransientError = false;
            if (mxSettled.status === 'fulfilled' && Array.isArray(mxSettled.value)) {
                mxHosts = [...mxSettled.value]
                    .sort((a, b) => (a?.priority ?? 0) - (b?.priority ?? 0))
                    .map((rec) => String(rec?.exchange || '').toLowerCase().trim().replace(/\.$/, ''))
                    // RFC 7505 Null MX is "." (which becomes "" after stripping trailing dot)
                    .filter((host) => host.length > 0);
            } else if (mxSettled.status === 'rejected') {
                const code = mxSettled.reason?.code;
                if (!NO_RECORD_DNS_CODES.has(code)) {
                    mxTransientError = true;
                }
            }

            const txtRecords = spfSettled.status === 'fulfilled'
                ? flattenTxtRecords(spfSettled.value)
                : [];
            const spfRecord = txtRecords.find((t) => /^v=spf1(\s|$)/i.test(t)) || null;

            const dmarcTxtRecords = dmarcSettled.status === 'fulfilled'
                ? flattenTxtRecords(dmarcSettled.value)
                : [];
            const dmarcRecord = dmarcTxtRecords.find((t) => /^v=dmarc1(\s|;|$)/i.test(t)) || null;

            const mxValid = mxHosts.length > 0;
            let deliverabilityStatus;
            if (mxValid) {
                deliverabilityStatus = 'valid_mx';
            } else if (mxTransientError) {
                deliverabilityStatus = 'skipped';
            } else {
                deliverabilityStatus = 'no_mx';
            }

            const mailProvider = mxValid ? identifyMailProvider(mxHosts) : null;

            return {
                domain,
                deliverabilityStatus,
                mailProvider,
                mxValid: deliverabilityStatus === 'skipped' ? null : mxValid,
                mxHosts,
                hasSpf: Boolean(spfRecord),
                spfRecord,
                hasDmarc: Boolean(dmarcRecord),
                dmarcRecord,
            };
        })();

        cache.set(domain, promise);
        const resolved = await promise;
        cache.set(domain, resolved);
        return resolved;
    }

    return {
        verifyDomain,
        getCacheSize: () => cache.size,
    };
}
