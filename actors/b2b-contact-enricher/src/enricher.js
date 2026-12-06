import { crawlCompanySite, normalizeTargetInput } from './crawler.js';
import { createDnsVerifier } from './dns_verifier.js';
import {
    classifyEmail,
    extractContactsFromHtml,
    mergeSocialCandidates,
    scoreEmail,
} from './extractor.js';
import { SsrfError } from './ssrf.js';
import { detectTechStackFromPage, mergeTechDetections } from './tech_stack.js';

export function collectTargetInputs(input = {}) {
    const rawList = [
        ...(Array.isArray(input.domains) ? input.domains : []),
        ...(Array.isArray(input.urls) ? input.urls : []),
    ];

    const seen = new Set();
    const deduped = [];

    for (const item of rawList) {
        if (typeof item !== 'string') continue;
        const trimmed = item.trim();
        if (!trimmed) continue;

        const normalized = normalizeTargetInput(trimmed);
        // Deduplicate by normalized URL (if parseable) or raw lowercase string
        const key = normalized
            ? `${normalized.rootDomain || normalized.hostname}::${new URL(normalized.url).pathname.replace(/\/+$/, '') || '/'}`
            : trimmed.toLowerCase();

        if (seen.has(key)) continue;
        seen.add(key);
        deduped.push(trimmed);
    }

    return deduped;
}

export async function enrichCompanySite(rawInput, {
    maxPagesPerSite = 5,
    verifyEmailsDns = true,
    detectTechStack = true,
    timeoutMs = 15000,
    fetchImpl = fetch,
    lookupImpl = undefined,
    dnsVerifier = null,
    dnsImpl = undefined,
    proxyUrl = null,
} = {}) {
    const verifier = dnsVerifier || createDnsVerifier({
        dnsImpl,
        enabled: verifyEmailsDns,
    });
    const parsedTarget = normalizeTargetInput(rawInput);

    try {
        const crawlResult = await crawlCompanySite(rawInput, {
            maxPagesPerSite,
            timeoutMs,
            fetchImpl,
            lookupImpl,
            proxyUrl,
        });

        const emailSourceRank = { mailto: 4, json_ld: 3, cfemail: 3, data_attr: 2, obfuscated: 2, text: 1 };
        const emailMap = new Map();
        const phoneSet = new Map(); // digits key -> display
        const allSocialCandidates = [];
        const sameAsSet = new Set();
        const techDetectionsPerPage = [];

        const company = {
            name: null,
            description: null,
            logo: null,
            address: null,
            sameAs: [],
        };

        for (const page of crawlResult.pages) {
            const extracted = extractContactsFromHtml(page.html, page.url);

            for (const entry of extracted.emails) {
                const existing = emailMap.get(entry.email);
                if (!existing || (emailSourceRank[entry.source] || 0) > (emailSourceRank[existing.source] || 0)) {
                    emailMap.set(entry.email, { ...entry, foundOn: page.url });
                }
            }

            for (const phone of extracted.phones) {
                const digitsKey = phone.replace(/\D/g, '');
                if (!phoneSet.has(digitsKey)) {
                    phoneSet.set(digitsKey, phone);
                }
            }

            for (const social of extracted.socialCandidates) {
                allSocialCandidates.push(social);
            }

            if (extracted.company) {
                if (!company.name && extracted.company.name) company.name = extracted.company.name;
                if (!company.description && extracted.company.description) company.description = extracted.company.description;
                if (!company.logo && extracted.company.logo) company.logo = extracted.company.logo;
                if (!company.address && extracted.company.address) company.address = extracted.company.address;
                for (const s of extracted.company.sameAs || []) {
                    sameAsSet.add(s);
                }
            }

            if (detectTechStack) {
                techDetectionsPerPage.push(
                    detectTechStackFromPage({ html: page.html, headers: page.headers })
                );
            }
        }

        company.sameAs = [...sameAsSet];

        // Verify company root domain DNS + all discovered email domains
        const uniqueDomains = new Set();
        if (crawlResult.rootDomain) uniqueDomains.add(crawlResult.rootDomain);
        for (const email of emailMap.keys()) {
            const emailDomain = email.split('@')[1];
            if (emailDomain) uniqueDomains.add(emailDomain);
        }

        const dnsMap = new Map();
        await Promise.all(
            [...uniqueDomains].map(async (domain) => {
                const dnsInfo = await verifier.verifyDomain(domain);
                dnsMap.set(domain, dnsInfo);
            })
        );

        const domainDns = crawlResult.rootDomain
            ? (dnsMap.get(crawlResult.rootDomain) || null)
            : null;

        // Classify, attach DNS verification, and rank emails
        const enrichedEmails = [];
        for (const entry of emailMap.values()) {
            const emailDomain = entry.email.split('@')[1];
            const category = classifyEmail(entry.email);
            const dnsInfo = dnsMap.get(emailDomain);
            const deliverabilityStatus = dnsInfo?.deliverabilityStatus
                || (category === 'disposable' ? 'disposable' : 'skipped');

            const score = scoreEmail({
                email: entry.email,
                category,
                source: entry.source,
                deliverabilityStatus,
            }, crawlResult.rootDomain);

            enrichedEmails.push({
                email: entry.email,
                domain: emailDomain,
                category,
                score,
                source: entry.source,
                foundOn: entry.foundOn,
                deliverabilityStatus,
                mailProvider: dnsInfo?.mailProvider ?? null,
                mxValid: dnsInfo?.mxValid ?? null,
                hasSpf: dnsInfo?.hasSpf ?? null,
                hasDmarc: dnsInfo?.hasDmarc ?? null,
            });
        }

        enrichedEmails.sort((a, b) => (b.score - a.score) || a.email.localeCompare(b.email));

        const primary = enrichedEmails[0] || null;
        const { socialLinks, socialProfiles } = mergeSocialCandidates(allSocialCandidates);
        const { techStack, techStackDetails } = detectTechStack
            ? mergeTechDetections(techDetectionsPerPage)
            : { techStack: [], techStackDetails: [] };

        return {
            input: crawlResult.input,
            domain: crawlResult.rootDomain,
            websiteUrl: crawlResult.websiteUrl,
            status: 'enriched',
            error: null,
            company,
            primaryEmail: primary?.email ?? null,
            primaryEmailCategory: primary?.category ?? null,
            primaryEmailStatus: primary?.deliverabilityStatus ?? (domainDns?.deliverabilityStatus ?? null),
            mailProvider: primary?.mailProvider ?? (domainDns?.mailProvider ?? null),
            emails: enrichedEmails,
            domainDns,
            phones: [...phoneSet.values()],
            socialLinks,
            socialProfiles,
            techStack,
            techStackCount: techStack.length,
            techStackDetails,
            pagesCrawled: crawlResult.pages.length,
            crawledUrls: crawlResult.pages.map((p) => p.url),
            enrichedAt: new Date().toISOString(),
        };
    } catch (err) {
        const isSsrf = err instanceof SsrfError || err?.name === 'SsrfError';
        return {
            input: rawInput,
            domain: parsedTarget?.rootDomain || parsedTarget?.hostname || null,
            websiteUrl: parsedTarget?.url || null,
            status: isSsrf ? 'blocked_ssrf' : 'error',
            error: err?.message || String(err),
            company: {
                name: null,
                description: null,
                logo: null,
                address: null,
                sameAs: [],
            },
            primaryEmail: null,
            primaryEmailCategory: null,
            primaryEmailStatus: null,
            mailProvider: null,
            emails: [],
            domainDns: null,
            phones: [],
            socialLinks: {
                linkedin: null,
                twitter_x: null,
                github: null,
                facebook: null,
                instagram: null,
                youtube: null,
                tiktok: null,
            },
            socialProfiles: [],
            techStack: [],
            techStackCount: 0,
            techStackDetails: [],
            pagesCrawled: 0,
            crawledUrls: [],
            enrichedAt: new Date().toISOString(),
        };
    }
}

export async function runBatchEnrichment(input = {}, {
    fetchImpl = fetch,
    lookupImpl = undefined,
    dnsImpl = undefined,
    getProxyUrl = null,
    onSiteEnriched = null,
} = {}) {
    const targets = collectTargetInputs(input);
    const maxPagesPerSite = Math.min(25, Math.max(1, Number(input.maxPagesPerSite) || 5));
    const verifyEmailsDns = input.verifyEmailsDns !== false;
    const detectTechStack = input.detectTechStack !== false;
    const concurrency = Math.min(25, Math.max(1, Number(input.concurrency) || 5));
    const timeoutMs = Math.min(60000, Math.max(2000, Number(input.requestTimeoutMs) || 15000));

    const dnsVerifier = createDnsVerifier({
        dnsImpl,
        enabled: verifyEmailsDns,
    });

    const results = new Array(targets.length);
    let nextIndex = 0;
    let stopRequested = false;

    async function worker() {
        while (!stopRequested) {
            const currentIndex = nextIndex;
            if (currentIndex >= targets.length) break;
            nextIndex += 1;

            const rawTarget = targets[currentIndex];
            const proxyUrl = typeof getProxyUrl === 'function' ? await getProxyUrl() : null;

            const record = await enrichCompanySite(rawTarget, {
                maxPagesPerSite,
                verifyEmailsDns,
                detectTechStack,
                timeoutMs,
                fetchImpl,
                lookupImpl,
                dnsVerifier,
                proxyUrl,
            });

            results[currentIndex] = record;

            if (typeof onSiteEnriched === 'function') {
                const cbResult = await onSiteEnriched(record);
                if (cbResult && cbResult.stop === true) {
                    stopRequested = true;
                }
            }
        }
    }

    const workerCount = Math.min(concurrency, targets.length);
    if (workerCount > 0) {
        await Promise.all(Array.from({ length: workerCount }, () => worker()));
    }

    const completed = results.filter(Boolean);
    const enrichedCount = completed.filter((r) => r.status === 'enriched').length;
    const errorCount = completed.filter((r) => r.status === 'error').length;
    const ssrfBlockedCount = completed.filter((r) => r.status === 'blocked_ssrf').length;
    const totalEmailsFound = completed.reduce((acc, r) => acc + r.emails.length, 0);
    const totalTechDetections = completed.reduce((acc, r) => acc + r.techStackCount, 0);

    return {
        results: completed,
        summary: {
            totalTargets: targets.length,
            processedCount: completed.length,
            enrichedCount,
            errorCount,
            ssrfBlockedCount,
            totalEmailsFound,
            totalTechDetections,
            dnsCacheSize: dnsVerifier.getCacheSize(),
            stoppedEarlyByBudget: stopRequested,
        },
    };
}
