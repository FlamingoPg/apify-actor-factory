import {
    clampInt,
    fetchJsonSafe,
    formatIsoNow,
    normalizeOutputFormat,
    sanitizeText,
} from './http_utils.js';

export const ENTITY_COMPLIANCE_SCHEMA = {
    name: 'entity_compliance_mcp',
    title: 'Corporate KYB & LEI Compliance Lookup',
    description: 'Verify corporate legal entities via the official GLEIF LEI Registry API (api.gleif.org) and cross-check against the SEC EDGAR public issuer index: legal status, registration standing, jurisdiction, parent/child hierarchy, KYB risk flags, and LLM-ready Markdown brief.',
    priceUsd: '0.05',
    category: 'compliance',
    tags: ['kyb', 'lei', 'gleif', 'compliance', 'sec-edgar', 'corporate-registry', 'sanctions-prep', 'mcp'],
    exampleInput: {
        query: 'Apple Inc.',
        includeRelationships: true,
        includeSecCrossCheck: true,
        maxMatches: 3,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
            query: {
                type: 'string',
                description: 'Legal entity name (e.g. "Apple Inc.", "Stripe, Inc.") or 20-character LEI code (e.g. "HWUPKR0MPOU8FGXBT394").',
            },
            lei: {
                type: 'string',
                description: 'Direct 20-character Legal Entity Identifier (alternative to query).',
            },
            ticker: {
                type: 'string',
                description: 'Optional stock ticker hint for SEC EDGAR cross-check (e.g. "AAPL").',
            },
            includeRelationships: {
                type: 'boolean',
                description: 'Fetch GLEIF direct parent, ultimate parent, and direct children links for the primary match.',
                default: true,
            },
            includeSecCrossCheck: {
                type: 'boolean',
                description: 'Cross-check matched entities against SEC EDGAR public issuer index.',
                default: true,
            },
            maxMatches: {
                type: 'integer',
                description: 'Maximum GLEIF records to return (1-10).',
                minimum: 1,
                maximum: 10,
                default: 5,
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
        required: ['generatedAt', 'query', 'matches', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            query: { type: 'string' },
            matches: { type: 'array', items: { type: 'object' } },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    matchesFound: { type: 'integer' },
                    activeEntities: { type: 'integer' },
                    lapsedRegistrations: { type: 'integer' },
                    secPublicMatches: { type: 'integer' },
                    primaryLei: { type: ['string', 'null'] },
                },
            },
        },
    },
};

const LEI_REGEX = /^[A-Z0-9]{18}[0-9]{2}$/;
const SEC_USER_AGENT = 'ApifyActorFactory-x402Gateway/1.0 (compliance@apify-actor-factory.local)';

// Module-level cache only used with default global fetch (never interferes with injected mock fetchImpl)
let cachedSecIndex = null;
let cachedSecIndexAt = 0;

export function isLeiCode(value) {
    return LEI_REGEX.test(String(value || '').trim().toUpperCase());
}

export function normalizeCompanyName(name) {
    return String(name || '')
        .toLowerCase()
        .replace(/[.,&'’"()/\\-]/g, ' ')
        .replace(/\b(incorporated|inc|corporation|corp|company|co|limited|ltd|llc|llp|lp|plc|nv|sa|ag|gmbh|se|holdings|group|the)\b/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function formatAddress(addr) {
    if (!addr || typeof addr !== 'object') return null;
    const lines = Array.isArray(addr.addressLines) ? addr.addressLines.filter(Boolean) : [];
    const parts = [
        ...lines,
        addr.city,
        addr.region,
        addr.postalCode,
        addr.country,
    ].filter(Boolean);
    return parts.length > 0 ? parts.join(', ') : null;
}

export function normalizeGleifRecord(rec) {
    const attrs = rec?.attributes || {};
    const entity = attrs.entity || {};
    const reg = attrs.registration || {};
    const lei = rec?.id || attrs.lei || null;

    const legalName = entity.legalName?.name || null;
    const otherNames = Array.isArray(entity.otherNames)
        ? entity.otherNames.map((n) => n?.name).filter(Boolean).slice(0, 5)
        : [];

    const entityStatus = String(entity.status || 'UNKNOWN').toUpperCase();
    const registrationStatus = String(reg.status || 'UNKNOWN').toUpperCase();

    return {
        lei,
        legalName,
        otherNames,
        entityStatus,
        registrationStatus,
        jurisdiction: entity.jurisdiction || entity.legalAddress?.country || null,
        category: entity.category || null,
        legalForm: entity.legalForm?.id || entity.legalForm?.other || null,
        registeredAs: entity.registeredAs || null,
        legalAddress: formatAddress(entity.legalAddress),
        headquartersAddress: formatAddress(entity.headquartersAddress),
        initialRegistrationDate: reg.initialRegistrationDate || null,
        lastUpdateDate: reg.lastUpdateDate || null,
        nextRenewalDate: reg.nextRenewalDate || null,
        managingLou: reg.managingLou || null,
        corroborationLevel: reg.corroborationLevel || null,
        conformityFlag: attrs.conformityFlag || null,
        gleifUrl: lei ? `https://search.gleif.org/#/record/${lei}` : null,
    };
}

async function fetchSecCompanyIndex(fetchImpl) {
    const isDefaultFetch = fetchImpl === fetch;
    const now = Date.now();
    if (isDefaultFetch && cachedSecIndex && now - cachedSecIndexAt < 3_600_000) {
        return { ok: true, entries: cachedSecIndex };
    }

    const res = await fetchJsonSafe('https://www.sec.gov/files/company_tickers.json', {
        headers: { 'User-Agent': SEC_USER_AGENT },
    }, { fetchImpl, timeoutMs: 8500 });

    if (!res.ok || !res.data || typeof res.data !== 'object') {
        return { ok: false, entries: [], error: res.error || 'SEC EDGAR index unavailable' };
    }

    const entries = Object.values(res.data)
        .filter((e) => e && e.ticker && e.title)
        .map((e) => ({
            cik: String(e.cik_str).padStart(10, '0'),
            ticker: String(e.ticker).toUpperCase(),
            title: String(e.title),
            normTitle: normalizeCompanyName(e.title),
        }));

    if (isDefaultFetch && entries.length > 0) {
        cachedSecIndex = entries;
        cachedSecIndexAt = now;
    }

    return { ok: true, entries };
}

export function matchSecIssuer(legalName, secEntries = [], tickerHint = null) {
    if (!Array.isArray(secEntries) || secEntries.length === 0) {
        return { matched: false };
    }

    if (tickerHint) {
        const upperTicker = String(tickerHint).trim().toUpperCase();
        const byTicker = secEntries.find((e) => e.ticker === upperTicker);
        if (byTicker) {
            return {
                matched: true,
                matchMethod: 'ticker',
                cik: byTicker.cik,
                ticker: byTicker.ticker,
                title: byTicker.title,
                secUrl: `https://www.sec.gov/edgar/browse/?CIK=${byTicker.cik}`,
            };
        }
    }

    const norm = normalizeCompanyName(legalName);
    if (!norm || norm.length < 2) return { matched: false };

    const exact = secEntries.find((e) => e.normTitle === norm);
    if (exact) {
        return {
            matched: true,
            matchMethod: 'exact_name',
            cik: exact.cik,
            ticker: exact.ticker,
            title: exact.title,
            secUrl: `https://www.sec.gov/edgar/browse/?CIK=${exact.cik}`,
        };
    }

    // Secondary token-prefix match for longer names
    if (norm.length >= 5) {
        const prefix = secEntries.find((e) => e.normTitle.startsWith(`${norm} `) || norm.startsWith(`${e.normTitle} `));
        if (prefix && prefix.normTitle.length >= 4) {
            return {
                matched: true,
                matchMethod: 'prefix_name',
                cik: prefix.cik,
                ticker: prefix.ticker,
                title: prefix.title,
                secUrl: `https://www.sec.gov/edgar/browse/?CIK=${prefix.cik}`,
            };
        }
    }

    return { matched: false };
}

async function fetchGleifRelationships(lei, { fetchImpl }) {
    const base = `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(lei)}`;
    const headers = { Accept: 'application/vnd.api+json' };

    const [directParentRes, ultimateParentRes, childrenRes] = await Promise.all([
        fetchJsonSafe(`${base}/direct-parent`, { headers }, { fetchImpl, timeoutMs: 6500 }),
        fetchJsonSafe(`${base}/ultimate-parent`, { headers }, { fetchImpl, timeoutMs: 6500 }),
        fetchJsonSafe(`${base}/direct-children?page[size]=5`, { headers }, { fetchImpl, timeoutMs: 6500 }),
    ]);

    const summarizeParent = (res) => {
        if (!res.ok || !res.data?.data) return null;
        const d = res.data.data;
        return {
            lei: d.id || d.attributes?.lei || null,
            legalName: d.attributes?.entity?.legalName?.name || null,
            jurisdiction: d.attributes?.entity?.jurisdiction || null,
            entityStatus: d.attributes?.entity?.status || null,
        };
    };

    const childrenArray = childrenRes.ok && Array.isArray(childrenRes.data?.data)
        ? childrenRes.data.data
        : [];
    const totalChildren = childrenRes.data?.meta?.pagination?.total ?? childrenArray.length;

    return {
        directParent: summarizeParent(directParentRes),
        ultimateParent: summarizeParent(ultimateParentRes),
        directChildrenCount: totalChildren,
        directChildrenSample: childrenArray.slice(0, 5).map((c) => ({
            lei: c.id || c.attributes?.lei || null,
            legalName: c.attributes?.entity?.legalName?.name || null,
            jurisdiction: c.attributes?.entity?.jurisdiction || null,
            entityStatus: c.attributes?.entity?.status || null,
        })),
    };
}

export function evaluateKybCompliance(record, secMatch) {
    let risk = 10; // baseline due diligence score
    const flags = [];

    if (record.entityStatus === 'ACTIVE') {
        flags.push('ACTIVE_ENTITY');
    } else {
        risk += 45;
        flags.push(`ENTITY_STATUS_${record.entityStatus}`);
    }

    if (record.registrationStatus === 'ISSUED') {
        flags.push('LEI_ISSUED');
    } else if (record.registrationStatus === 'LAPSED') {
        risk += 25;
        flags.push('LAPSED_REGISTRATION');
    } else if (record.registrationStatus === 'RETIRED' || record.registrationStatus === 'MERGED' || record.registrationStatus === 'ANNULLED') {
        risk += 35;
        flags.push(`REGISTRATION_${record.registrationStatus}`);
    } else {
        risk += 15;
        flags.push(`REGISTRATION_${record.registrationStatus}`);
    }

    if (record.corroborationLevel === 'FULLY_CORROBORATED') {
        risk -= 5;
        flags.push('FULLY_CORROBORATED');
    } else if (record.corroborationLevel === 'ENTITY_SUPPLIED_ONLY') {
        risk += 10;
        flags.push('ENTITY_SUPPLIED_ONLY');
    }

    if (secMatch?.matched) {
        risk -= 5;
        flags.push('SEC_PUBLIC_ISSUER');
    }

    const kybRiskScore = Math.min(100, Math.max(0, Math.round(risk)));
    let standing = 'GOOD_STANDING';
    if (kybRiskScore >= 55) standing = 'HIGH_RISK';
    else if (kybRiskScore >= 25) standing = 'REVIEW_REQUIRED';

    return { kybRiskScore, standing, complianceFlags: flags };
}

function buildMarkdownBrief(result) {
    const lines = [
        '# Corporate KYB & LEI Compliance Intelligence',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Query**: \`${result.query}\``,
        `- **GLEIF Matches Found**: ${result.summary.matchesFound} (${result.summary.activeEntities} ACTIVE, ${result.summary.lapsedRegistrations} LAPSED)`,
        `- **SEC EDGAR Public Issuer Matches**: ${result.summary.secPublicMatches}`,
        `- **Primary LEI**: ${result.summary.primaryLei || 'None found'}`,
        '',
    ];

    if (result.matches.length === 0) {
        lines.push('No matching GLEIF LEI records were found for the provided query.');
        return lines.join('\n');
    }

    lines.push(
        '## Matched Legal Entities',
        '',
        '| Legal Name | LEI | Jurisdiction | Entity Status | LEI Registration | SEC Ticker | Standing |',
        '| --- | --- | --- | --- | --- | --- | --- |'
    );

    for (const m of result.matches) {
        const ticker = m.secEdgarMatch?.matched ? `$${m.secEdgarMatch.ticker}` : '-';
        lines.push(
            `| ${sanitizeText(m.legalName || 'Unknown', 48)} | \`${m.lei || 'n/a'}\` | ${m.jurisdiction || 'n/a'} | ${m.entityStatus} | ${m.registrationStatus} | ${ticker} | **${m.standing}** (${m.kybRiskScore}) |`
        );
    }

    const primary = result.matches[0];
    lines.push('', `### Primary Entity Profile: ${primary.legalName} (\`${primary.lei}\`)`);
    if (primary.legalAddress) lines.push(`- **Legal Address**: ${primary.legalAddress}`);
    if (primary.headquartersAddress && primary.headquartersAddress !== primary.legalAddress) {
        lines.push(`- **Headquarters**: ${primary.headquartersAddress}`);
    }
    if (primary.nextRenewalDate) lines.push(`- **Next LEI Renewal**: ${primary.nextRenewalDate.slice(0, 10)}`);
    if (primary.complianceFlags.length > 0) lines.push(`- **Compliance Flags**: ${primary.complianceFlags.join(', ')}`);
    if (primary.secEdgarMatch?.matched) {
        lines.push(`- **SEC EDGAR Cross-Check**: Matched **${primary.secEdgarMatch.title}** (Ticker: \`${primary.secEdgarMatch.ticker}\`, CIK: \`${primary.secEdgarMatch.cik}\`)`);
    }
    if (primary.parentChild) {
        const dp = primary.parentChild.directParent;
        const up = primary.parentChild.ultimateParent;
        lines.push(`- **Direct Parent**: ${dp ? `${dp.legalName} (\`${dp.lei}\`)` : 'None / Top-level reporting entity'}`);
        lines.push(`- **Ultimate Parent**: ${up ? `${up.legalName} (\`${up.lei}\`)` : 'None / Top-level reporting entity'}`);
        lines.push(`- **Direct Subsidiaries (GLEIF)**: ${primary.parentChild.directChildrenCount}`);
    }

    return lines.join('\n');
}

export async function runEntityCompliance(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    const rawQuery = String(rawInput.lei || rawInput.query || rawInput.entityName || '').trim();
    if (!rawQuery || rawQuery.length < 2) {
        throw new Error('Input requires "query" (legal entity name or 20-char LEI) or "lei".');
    }

    const maxMatches = clampInt(rawInput.maxMatches, 1, 10, 5);
    const includeRelationships = rawInput.includeRelationships !== false;
    const includeSecCrossCheck = rawInput.includeSecCrossCheck !== false;
    const tickerHint = rawInput.ticker ? String(rawInput.ticker).trim().toUpperCase() : null;
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');

    const gleifHeaders = { Accept: 'application/vnd.api+json' };
    let rawRecords = [];
    let gleifSource = 'gleif-api-v1';
    let gleifError = null;

    if (isLeiCode(rawQuery)) {
        const leiUpper = rawQuery.toUpperCase();
        const res = await fetchJsonSafe(
            `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(leiUpper)}`,
            { headers: gleifHeaders },
            { fetchImpl, timeoutMs: 9000 }
        );
        if (res.ok && res.data?.data) {
            rawRecords = [res.data.data];
        } else {
            gleifError = res.error || `LEI ${leiUpper} not found`;
        }
    } else {
        const exactUrl = `https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=${encodeURIComponent(rawQuery)}&page[size]=${maxMatches}`;
        const exactRes = await fetchJsonSafe(exactUrl, { headers: gleifHeaders }, { fetchImpl, timeoutMs: 9000 });
        if (exactRes.ok && Array.isArray(exactRes.data?.data) && exactRes.data.data.length > 0) {
            rawRecords = exactRes.data.data;
        } else {
            // Fallback to fulltext search when legalName filter returns empty
            const ftUrl = `https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${encodeURIComponent(rawQuery)}&page[size]=${maxMatches}`;
            const ftRes = await fetchJsonSafe(ftUrl, { headers: gleifHeaders }, { fetchImpl, timeoutMs: 9000 });
            if (ftRes.ok && Array.isArray(ftRes.data?.data)) {
                rawRecords = ftRes.data.data;
                gleifSource = 'gleif-api-v1-fulltext';
            } else {
                gleifError = ftRes.error || exactRes.error || 'GLEIF API unavailable';
            }
        }
    }

    const secPromise = includeSecCrossCheck
        ? fetchSecCompanyIndex(fetchImpl)
        : Promise.resolve({ ok: false, entries: [] });

    const normalizedBase = rawRecords.slice(0, maxMatches).map(normalizeGleifRecord);

    // Fetch parent/child tree for the primary match (keeps request well under Vercel 30s timeout)
    const primaryLei = normalizedBase[0]?.lei || null;
    const [secIndex, primaryRelationships] = await Promise.all([
        secPromise,
        includeRelationships && primaryLei
            ? fetchGleifRelationships(primaryLei, { fetchImpl })
            : Promise.resolve(null),
    ]);

    const matches = normalizedBase.map((rec, idx) => {
        const secEdgarMatch = includeSecCrossCheck
            ? matchSecIssuer(rec.legalName, secIndex.entries, idx === 0 ? tickerHint : null)
            : { matched: false };
        const evaluation = evaluateKybCompliance(rec, secEdgarMatch);
        return {
            ...rec,
            parentChild: idx === 0 ? primaryRelationships : null,
            secEdgarMatch,
            ...evaluation,
        };
    });

    const summary = {
        matchesFound: matches.length,
        activeEntities: matches.filter((m) => m.entityStatus === 'ACTIVE').length,
        lapsedRegistrations: matches.filter((m) => m.registrationStatus === 'LAPSED').length,
        secPublicMatches: matches.filter((m) => m.secEdgarMatch?.matched).length,
        primaryLei,
        gleifSource,
        secIndexAvailable: secIndex.ok,
        ...(gleifError ? { gleifError } : {}),
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        query: rawQuery,
        matches,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
