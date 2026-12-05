/**
 * Core business logic for `ssl-ct-subdomain-recon-mcp`.
 * Pure, dependency-injectable DevSecOps reconnaissance module using:
 *  - Public Certificate Transparency logs (crt.sh primary + CertSpotter public fallback)
 *  - Public RDAP domain registration registries (rdap.org)
 */

export const USER_AGENT = 'ApifySslCtReconMcp/1.0 (+https://apify.com)';
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function clampInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

export function normalizeDomain(raw) {
    let cleaned = String(raw || '').trim().toLowerCase();
    cleaned = cleaned.replace(/^https?:\/\//, '');
    cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0];
    cleaned = cleaned.replace(/:\d+$/, '');
    cleaned = cleaned.replace(/^\*\./, '');
    cleaned = cleaned.replace(/\.+$/, '');
    if (!DOMAIN_REGEX.test(cleaned)) {
        return null;
    }
    return cleaned;
}

export function normalizeInput(rawInput = {}) {
    const rawDomains = Array.isArray(rawInput.domains) ? rawInput.domains : ['example.com'];
    const domains = [];
    const invalidDomains = [];

    for (const d of rawDomains) {
        const normalized = normalizeDomain(d);
        if (normalized) {
            if (!domains.includes(normalized)) domains.push(normalized);
        } else if (String(d || '').trim()) {
            invalidDomains.push(String(d).trim());
        }
    }

    if (domains.length === 0) {
        throw new Error('Input "domains" must contain at least one valid root domain (e.g. "example.com").');
    }

    const allowedFormats = new Set(['json', 'mcp_markdown', 'both']);
    return {
        domains,
        invalidDomains,
        includeExpired: Boolean(rawInput.includeExpired),
        expiryWarningDays: clampInt(rawInput.expiryWarningDays, 30, 1, 365),
        includeRdap: rawInput.includeRdap !== false,
        maxSubdomains: clampInt(rawInput.maxSubdomains, 100, 1, 1000),
        outputFormat: allowedFormats.has(rawInput.outputFormat) ? rawInput.outputFormat : 'mcp_markdown',
        requestTimeoutMs: clampInt(rawInput.requestTimeoutMs, 20000, 2000, 60000),
    };
}

export async function fetchJsonWithRetry(url, {
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    timeoutMs = 20000,
    maxRetries = 2,
    headers = {},
} = {}) {
    let lastError = null;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const response = await fetchImpl(url, {
                method: 'GET',
                headers: {
                    'User-Agent': USER_AGENT,
                    Accept: 'application/json',
                    ...headers,
                },
                redirect: 'follow',
                signal: controller.signal,
            });
            clearTimeout(timer);

            if (response.ok) {
                const text = await response.text();
                try {
                    return JSON.parse(text);
                } catch (parseErr) {
                    throw new Error(`Invalid JSON returned from ${url}: ${parseErr.message}`);
                }
            }

            if ((response.status === 429 || response.status >= 500) && attempt < maxRetries) {
                await sleepImpl(600 * (2 ** attempt));
                continue;
            }

            const err = new Error(`HTTP ${response.status} from ${url}`);
            err.status = response.status;
            throw err;
        } catch (err) {
            clearTimeout(timer);
            lastError = err;
            if (err.status && err.status >= 400 && err.status < 500 && err.status !== 429) {
                throw err;
            }
            if (attempt < maxRetries) {
                await sleepImpl(600 * (2 ** attempt));
            }
        }
    }
    throw lastError;
}

export function extractIssuerOrganization(issuerName) {
    if (!issuerName) return 'Unknown Issuer';
    const str = String(issuerName);
    const oMatch = str.match(/(?:^|,\s*)O=([^,]+)/i);
    if (oMatch) return oMatch[1].replace(/^"|"$/g, '').trim();
    const cnMatch = str.match(/(?:^|,\s*)CN=([^,]+)/i);
    if (cnMatch) return cnMatch[1].replace(/^"|"$/g, '').trim();
    return str.trim().slice(0, 80);
}

export function normalizeCrtShEntries(crtEntries) {
    if (!Array.isArray(crtEntries)) return [];
    const normalized = [];
    for (const row of crtEntries) {
        if (!row) continue;
        const rawNames = [
            ...(row.name_value ? String(row.name_value).split(/\r?\n/) : []),
            ...(row.common_name ? [String(row.common_name)] : []),
        ];
        normalized.push({
            id: row.id ? String(row.id) : null,
            dnsNames: rawNames,
            issuerName: row.issuer_name || '',
            issuerOrganization: extractIssuerOrganization(row.issuer_name),
            notBefore: parseIsoDate(row.not_before),
            notAfter: parseIsoDate(row.not_after),
            serialNumber: row.serial_number || null,
        });
    }
    return normalized;
}

export function normalizeCertSpotterEntries(csEntries) {
    if (!Array.isArray(csEntries)) return [];
    return csEntries.map((row) => {
        const issuerName = row.issuer?.friendly_name || row.issuer?.name || '';
        return {
            id: row.id ? String(row.id) : null,
            dnsNames: Array.isArray(row.dns_names) ? row.dns_names : [],
            issuerName,
            issuerOrganization: extractIssuerOrganization(issuerName),
            notBefore: parseIsoDate(row.not_before),
            notAfter: parseIsoDate(row.not_after),
            serialNumber: row.cert_sha256 ? String(row.cert_sha256).slice(0, 32) : null,
        };
    });
}

function parseIsoDate(val) {
    if (!val) return null;
    const str = String(val).trim();
    const candidate = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(str) ? `${str}Z` : str;
    const ts = Date.parse(candidate);
    if (!Number.isFinite(ts)) return null;
    return new Date(ts).toISOString();
}

export function aggregateSubdomainsFromCt(normalizedEntries, {
    rootDomain,
    nowMs = Date.now(),
    expiryWarningDays = 30,
    includeExpired = false,
    maxSubdomains = 100,
}) {
    const byHostname = new Map();
    const issuerCounts = new Map();
    const rootLower = rootDomain.toLowerCase();

    for (const entry of normalizedEntries) {
        const notAfterMs = entry.notAfter ? Date.parse(entry.notAfter) : null;
        const notBeforeMs = entry.notBefore ? Date.parse(entry.notBefore) : null;
        const uniqueEntryNames = new Set(
            (entry.dnsNames || [])
                .map((n) => String(n || '').trim().toLowerCase().replace(/\.+$/, ''))
                .filter(Boolean)
        );

        for (const hostname of uniqueEntryNames) {
            const isWildcard = hostname.startsWith('*.');
            const stripped = isWildcard ? hostname.slice(2) : hostname;
            if (!DOMAIN_REGEX.test(stripped)) continue;
            if (stripped !== rootLower && !stripped.endsWith(`.${rootLower}`)) continue;

            let agg = byHostname.get(hostname);
            if (!agg) {
                agg = {
                    hostname,
                    rootDomain: rootLower,
                    isWildcard,
                    certificateCount: 0,
                    firstSeen: entry.notBefore || null,
                    lastIssued: entry.notBefore || null,
                    issuers: new Set(),
                    latestCert: null,
                    latestNotAfterMs: -Infinity,
                };
                byHostname.set(hostname, agg);
            }

            agg.certificateCount += 1;
            if (entry.issuerOrganization) {
                agg.issuers.add(entry.issuerOrganization);
            }

            if (notBeforeMs !== null) {
                if (!agg.firstSeen || notBeforeMs < Date.parse(agg.firstSeen)) {
                    agg.firstSeen = entry.notBefore;
                }
                if (!agg.lastIssued || notBeforeMs > Date.parse(agg.lastIssued)) {
                    agg.lastIssued = entry.notBefore;
                }
            }

            const compareMs = notAfterMs !== null ? notAfterMs : -Infinity;
            if (compareMs >= agg.latestNotAfterMs) {
                agg.latestNotAfterMs = compareMs;
                agg.latestCert = {
                    issuerName: entry.issuerName,
                    issuerOrganization: entry.issuerOrganization,
                    notBefore: entry.notBefore,
                    notAfter: entry.notAfter,
                    serialNumber: entry.serialNumber,
                };
            }
        }
    }

    const allHosts = [];
    let activeCount = 0;
    let expiringSoonCount = 0;
    let expiredCount = 0;
    let wildcardCount = 0;

    for (const agg of byHostname.values()) {
        const latest = agg.latestCert;
        let daysUntilExpiry = null;
        let expiryStatus = 'unknown';

        if (latest?.notAfter) {
            const diffMs = Date.parse(latest.notAfter) - nowMs;
            daysUntilExpiry = Math.floor(diffMs / 86400000);
            if (daysUntilExpiry < 0) {
                expiryStatus = 'expired';
                expiredCount += 1;
            } else if (daysUntilExpiry <= expiryWarningDays) {
                expiryStatus = 'expiring_soon';
                expiringSoonCount += 1;
            } else {
                expiryStatus = 'active';
                activeCount += 1;
            }
        }

        if (agg.isWildcard) wildcardCount += 1;

        const issuerOrg = latest?.issuerOrganization || 'Unknown Issuer';
        issuerCounts.set(issuerOrg, (issuerCounts.get(issuerOrg) || 0) + 1);

        allHosts.push({
            recordType: 'ct_subdomain_asset',
            rootDomain: agg.rootDomain,
            hostname: agg.hostname,
            isWildcard: agg.isWildcard,
            certificateCount: agg.certificateCount,
            expiryStatus,
            daysUntilExpiry,
            issuerOrganization: issuerOrg,
            issuerName: latest?.issuerName || null,
            notBefore: latest?.notBefore || null,
            notAfter: latest?.notAfter || null,
            serialNumber: latest?.serialNumber || null,
            firstSeen: agg.firstSeen,
            lastIssued: agg.lastIssued,
            allIssuers: [...agg.issuers].sort(),
        });
    }

    const statusPriority = {
        expiring_soon: 0,
        active: 1,
        unknown: 2,
        expired: 3,
    };

    const filtered = allHosts
        .filter((item) => includeExpired || item.expiryStatus !== 'expired')
        .sort((a, b) => {
            const pDiff = (statusPriority[a.expiryStatus] ?? 9) - (statusPriority[b.expiryStatus] ?? 9);
            if (pDiff !== 0) return pDiff;
            if (a.expiryStatus === 'expiring_soon' && b.expiryStatus === 'expiring_soon') {
                return (a.daysUntilExpiry ?? 9999) - (b.daysUntilExpiry ?? 9999);
            }
            return a.hostname.localeCompare(b.hostname);
        });

    const returnedSubdomains = filtered.slice(0, maxSubdomains);
    const expiryAlerts = allHosts
        .filter((h) => h.expiryStatus === 'expiring_soon')
        .sort((a, b) => (a.daysUntilExpiry ?? 9999) - (b.daysUntilExpiry ?? 9999))
        .map((h) => ({
            hostname: h.hostname,
            daysUntilExpiry: h.daysUntilExpiry,
            notAfter: h.notAfter,
            issuerOrganization: h.issuerOrganization,
        }));

    const totalUnique = allHosts.length;
    const issuerDistribution = [...issuerCounts.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([issuer, count]) => ({
            issuer,
            count,
            sharePct: totalUnique > 0 ? Number(((count / totalUnique) * 100).toFixed(1)) : 0,
        }));

    return {
        subdomains: returnedSubdomains,
        expiryAlerts,
        issuerDistribution,
        stats: {
            totalCtEntriesParsed: normalizedEntries.length,
            totalUniqueHostnames: totalUnique,
            returnedSubdomains: returnedSubdomains.length,
            activeCount,
            expiringSoonCount,
            expiredCount,
            wildcardCount,
        },
    };
}

export function parseRdapResponse(rdapJson, nowMs = Date.now()) {
    if (!rdapJson || typeof rdapJson !== 'object') {
        return { available: false, error: 'Empty RDAP payload' };
    }

    const events = Array.isArray(rdapJson.events) ? rdapJson.events : [];
    const findEventDate = (action) => {
        const found = events.find((e) => String(e.eventAction || '').toLowerCase() === action);
        return found?.eventDate ? parseIsoDate(found.eventDate) : null;
    };

    const registeredAt = findEventDate('registration');
    const expiresAt = findEventDate('expiration');
    const lastChangedAt = findEventDate('last changed');
    const daysUntilDomainExpiry = expiresAt
        ? Math.floor((Date.parse(expiresAt) - nowMs) / 86400000)
        : null;

    let registrar = null;
    const entities = Array.isArray(rdapJson.entities) ? rdapJson.entities : [];
    const registrarEntity = entities.find((e) => Array.isArray(e.roles) && e.roles.includes('registrar'));
    if (registrarEntity?.vcardArray && Array.isArray(registrarEntity.vcardArray[1])) {
        const fnField = registrarEntity.vcardArray[1].find((f) => Array.isArray(f) && f[0] === 'fn');
        if (fnField && fnField[3]) {
            registrar = String(fnField[3]).trim();
        }
    }
    if (!registrar && registrarEntity?.handle) {
        registrar = String(registrarEntity.handle);
    }

    const nameservers = (Array.isArray(rdapJson.nameservers) ? rdapJson.nameservers : [])
        .map((ns) => String(ns.ldhName || ns.unicodeName || '').toLowerCase())
        .filter(Boolean)
        .sort();

    const statuses = (Array.isArray(rdapJson.status) ? rdapJson.status : []).map(String);

    return {
        available: true,
        domainName: rdapJson.ldhName || rdapJson.unicodeName || null,
        handle: rdapJson.handle || null,
        registrar,
        registeredAt,
        expiresAt,
        daysUntilDomainExpiry,
        lastChangedAt,
        statuses,
        nameservers,
        dnssecSigned: Boolean(rdapJson.secureDNS?.delegationSigned),
    };
}

export function renderMarkdownReport(result) {
    const lines = [
        '# DevSecOps SSL Certificate Transparency & RDAP Attack-Surface Brief',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Domains Audited**: ${result.summary.domainsProcessed} / ${result.summary.domainsRequested}`,
        `- **Subdomains Returned**: ${result.summary.totalSubdomainsReturned}`,
        `- **Expiring Certificate Alerts**: ${result.summary.totalExpiryAlerts}`,
        '',
    ];

    for (const domainReport of result.domains) {
        lines.push(`## Domain: \`${domainReport.rootDomain}\``);
        lines.push('');
        lines.push(
            `**CT Source**: \`${domainReport.ctSource}\` | **Unique Hostnames**: ${domainReport.stats.totalUniqueHostnames} (Active: ${domainReport.stats.activeCount}, Expiring Soon: ${domainReport.stats.expiringSoonCount}, Expired: ${domainReport.stats.expiredCount}, Wildcards: ${domainReport.stats.wildcardCount})`
        );
        lines.push('');

        if (domainReport.rdap) {
            lines.push('### RDAP Registration Posture');
            lines.push('');
            if (domainReport.rdap.available) {
                lines.push(`- **Registrar**: ${domainReport.rdap.registrar || 'Unknown'}`);
                lines.push(`- **Registered**: ${domainReport.rdap.registeredAt || 'N/A'} | **Expires**: ${domainReport.rdap.expiresAt || 'N/A'} (${domainReport.rdap.daysUntilDomainExpiry ?? 'N/A'} days left)`);
                lines.push(`- **DNSSEC Signed**: ${domainReport.rdap.dnssecSigned ? 'Yes' : 'No'}`);
                lines.push(`- **Statuses**: ${(domainReport.rdap.statuses || []).join(', ') || 'None'}`);
                lines.push(`- **Nameservers**: ${(domainReport.rdap.nameservers || []).join(', ') || 'None'}`);
            } else {
                lines.push(`- **RDAP Unavailable**: ${domainReport.rdap.error || 'Registry did not respond'}`);
            }
            lines.push('');
        }

        if (domainReport.expiryAlerts.length > 0) {
            lines.push(`### Expiring Certificate Alerts (<= ${result.input.expiryWarningDays} days)`);
            lines.push('');
            lines.push('| Hostname | Days Left | Expires (UTC) | Issuer |');
            lines.push('| :--- | ---: | :--- | :--- |');
            for (const alert of domainReport.expiryAlerts.slice(0, 20)) {
                lines.push(`| \`${alert.hostname}\` | ${alert.daysUntilExpiry} | ${alert.notAfter} | ${alert.issuerOrganization} |`);
            }
            lines.push('');
        }

        if (domainReport.issuerDistribution.length > 0) {
            lines.push('### Certificate Issuer Distribution');
            lines.push('');
            lines.push('| Issuer Organization | Hostnames | Share |');
            lines.push('| :--- | ---: | ---: |');
            for (const item of domainReport.issuerDistribution.slice(0, 10)) {
                lines.push(`| ${item.issuer} | ${item.count} | ${item.sharePct}% |`);
            }
            lines.push('');
        }

        const hostRows = result.records.filter(
            (r) => r.recordType === 'ct_subdomain_asset' && r.rootDomain === domainReport.rootDomain
        );
        if (hostRows.length > 0) {
            lines.push(`### Discovered Subdomains (Top ${Math.min(hostRows.length, 30)})`);
            lines.push('');
            lines.push('| Hostname | Status | Days Left | Certs | Issuer | Latest Expiry |');
            lines.push('| :--- | :--- | ---: | ---: | :--- | :--- |');
            for (const h of hostRows.slice(0, 30)) {
                lines.push(
                    `| \`${h.hostname}\` | ${h.expiryStatus} | ${h.daysUntilExpiry ?? 'N/A'} | ${h.certificateCount} | ${h.issuerOrganization} | ${h.notAfter || 'N/A'} |`
                );
            }
            lines.push('');
        }
    }

    if (result.errors.length > 0) {
        lines.push('## Warnings & Errors');
        lines.push('');
        for (const err of result.errors) {
            lines.push(`- **${err.domain}**: ${err.error}`);
        }
        lines.push('');
    }

    return lines.join('\n').trim() + '\n';
}

export async function runSslCtRecon(rawInput, {
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    nowImpl = () => Date.now(),
    onDomainCompleted = null,
    onSubdomainDiscovered = null,
} = {}) {
    const input = normalizeInput(rawInput);
    const nowMs = nowImpl();
    const domains = [];
    const records = [];
    const errors = input.invalidDomains.map((d) => ({
        domain: d,
        error: 'Invalid domain format; skipped.',
    }));

    let totalSubdomainsReturned = 0;
    let totalExpiryAlerts = 0;

    for (const rootDomain of input.domains) {
        let ctEntries = [];
        let ctSource = 'crt.sh';
        let ctError = null;

        const crtUrl = `https://crt.sh/?q=%25.${encodeURIComponent(rootDomain)}&output=json`;
        try {
            const rawCrt = await fetchJsonWithRetry(crtUrl, {
                fetchImpl,
                sleepImpl,
                timeoutMs: input.requestTimeoutMs,
                maxRetries: 2,
            });
            ctEntries = normalizeCrtShEntries(rawCrt);
        } catch (primaryErr) {
            ctError = primaryErr.message;
            const csUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(rootDomain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
            try {
                const rawCs = await fetchJsonWithRetry(csUrl, {
                    fetchImpl,
                    sleepImpl,
                    timeoutMs: input.requestTimeoutMs,
                    maxRetries: 1,
                });
                ctEntries = normalizeCertSpotterEntries(rawCs);
                ctSource = 'certspotter_fallback';
                ctError = null;
            } catch (fallbackErr) {
                ctSource = 'unavailable';
                errors.push({
                    domain: rootDomain,
                    error: `CT log lookup failed (crt.sh: ${primaryErr.message}; certspotter: ${fallbackErr.message})`,
                });
            }
        }

        const aggregated = aggregateSubdomainsFromCt(ctEntries, {
            rootDomain,
            nowMs,
            expiryWarningDays: input.expiryWarningDays,
            includeExpired: input.includeExpired,
            maxSubdomains: input.maxSubdomains,
        });

        let rdap = null;
        if (input.includeRdap) {
            const rdapUrl = `https://rdap.org/domain/${encodeURIComponent(rootDomain)}`;
            try {
                const rdapJson = await fetchJsonWithRetry(rdapUrl, {
                    fetchImpl,
                    sleepImpl,
                    timeoutMs: Math.min(input.requestTimeoutMs, 15000),
                    maxRetries: 1,
                    headers: { Accept: 'application/rdap+json, application/json' },
                });
                rdap = parseRdapResponse(rdapJson, nowMs);
            } catch (rdapErr) {
                rdap = { available: false, error: rdapErr.message };
            }
        }

        const domainSummaryRecord = {
            recordType: 'ct_domain_summary',
            rootDomain,
            hostname: rootDomain,
            ctSource,
            ctError,
            expiryStatus: aggregated.expiryAlerts.length > 0 ? 'has_expiry_alerts' : 'healthy',
            daysUntilExpiry: rdap?.daysUntilDomainExpiry ?? null,
            issuerOrganization: aggregated.issuerDistribution[0]?.issuer || 'N/A',
            notAfter: rdap?.expiresAt || null,
            stats: aggregated.stats,
            issuerDistribution: aggregated.issuerDistribution,
            expiryAlerts: aggregated.expiryAlerts,
            rdap,
        };

        domains.push({
            rootDomain,
            ctSource,
            stats: aggregated.stats,
            issuerDistribution: aggregated.issuerDistribution,
            expiryAlerts: aggregated.expiryAlerts,
            rdap,
        });

        records.push(domainSummaryRecord);
        if (onDomainCompleted) await onDomainCompleted(domainSummaryRecord);

        for (const sub of aggregated.subdomains) {
            records.push(sub);
            totalSubdomainsReturned += 1;
            if (onSubdomainDiscovered) await onSubdomainDiscovered(sub);
        }

        totalExpiryAlerts += aggregated.expiryAlerts.length;
    }

    const result = {
        actor: 'ssl-ct-subdomain-recon-mcp',
        generatedAt: new Date(nowMs).toISOString(),
        input: {
            domains: input.domains,
            includeExpired: input.includeExpired,
            expiryWarningDays: input.expiryWarningDays,
            includeRdap: input.includeRdap,
            maxSubdomains: input.maxSubdomains,
            outputFormat: input.outputFormat,
        },
        domains,
        records,
        errors,
        summary: {
            domainsRequested: input.domains.length,
            domainsProcessed: domains.length,
            totalSubdomainsReturned,
            totalExpiryAlerts,
        },
        markdown: null,
    };

    if (input.outputFormat === 'mcp_markdown' || input.outputFormat === 'both') {
        result.markdown = renderMarkdownReport(result);
    }

    return result;
}
