import {
    clampInt,
    fetchJsonSafe,
    formatIsoNow,
    normalizeOutputFormat,
} from './http_utils.js';

export const DNS_EMAIL_SECURITY_SCHEMA = {
    name: 'dns_email_security_mcp',
    title: 'Domain DNS & Email Security Posture Auditor',
    description: 'Audit domain DNS and email spoofing defenses via public DNS-over-HTTPS (Google/Cloudflare DoH): MX provider detection, SPF lookup/policy audit, DMARC enforcement, CAA certificate pinning, DNSSEC validation, 0-100 spoofing risk score, and LLM-ready Markdown brief.',
    priceUsd: '0.02',
    category: 'security',
    tags: ['dns', 'email-security', 'spf', 'dmarc', 'caa', 'dnssec', 'doh', 'anti-spoofing', 'mcp'],
    exampleInput: {
        domains: ['cloudflare.com'],
        checkDkim: false,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
            domains: {
                type: 'array',
                description: 'Root domains to audit (1-10, e.g. ["cloudflare.com", "github.com"]).',
                items: { type: 'string' },
                minItems: 1,
                maxItems: 10,
            },
            domain: {
                type: 'string',
                description: 'Single domain shorthand (alternative to domains array).',
            },
            checkDkim: {
                type: 'boolean',
                description: 'Probe common or custom DKIM selectors via TXT lookup.',
                default: false,
            },
            dkimSelectors: {
                type: 'array',
                description: 'Optional DKIM selectors to probe (up to 6, e.g. ["google", "selector1", "k1"]).',
                items: { type: 'string' },
                maxItems: 6,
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
        required: ['generatedAt', 'domains', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            domains: { type: 'array', items: { type: 'object' } },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    domainsRequested: { type: 'integer' },
                    domainsAudited: { type: 'integer' },
                    avgSpoofingRiskScore: { type: 'number' },
                    highRiskDomains: { type: 'integer' },
                    dnssecEnabledCount: { type: 'integer' },
                },
            },
        },
    },
};

const DEFAULT_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1'];

export function normalizeDomain(raw) {
    const str = String(raw || '').trim().toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, '')
        .replace(/\.$/, '');
    if (!str || str.length > 253 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(str)) {
        throw new Error(`Invalid domain "${raw}"`);
    }
    return str;
}

function unquoteTxtData(raw) {
    const s = String(raw || '').trim();
    // DoH returns TXT records quoted, sometimes split as `"part1" "part2"`
    if (s.includes('"')) {
        const parts = [];
        const re = /"((?:\\.|[^"\\])*)"/g;
        let m;
        while ((m = re.exec(s)) !== null) {
            parts.push(m[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
        }
        if (parts.length > 0) return parts.join('');
    }
    return s.replace(/^"|"$/g, '');
}

export function detectMailProvider(mxHosts = []) {
    const joined = mxHosts.map((m) => String(m.exchange || '').toLowerCase()).join(' ');
    if (!joined) return 'None / No MX';
    if (/aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com/.test(joined)) return 'Google Workspace';
    if (/mail\.protection\.outlook\.com|olc\.protection\.outlook\.com/.test(joined)) return 'Microsoft 365';
    if (/pphosted\.com|ppe-hosted\.com/.test(joined)) return 'Proofpoint';
    if (/mimecast\.com/.test(joined)) return 'Mimecast';
    if (/protonmail\.ch|proton\.me/.test(joined)) return 'Proton Mail';
    if (/messagingengine\.com|fastmail/.test(joined)) return 'Fastmail';
    if (/amazonses\.com|awsapps\.com/.test(joined)) return 'Amazon SES / WorkMail';
    if (/mailgun\.org/.test(joined)) return 'Mailgun';
    if (/zoho\.com|zoho\.eu/.test(joined)) return 'Zoho Mail';
    if (/mx\.cloudflare\.net/.test(joined)) return 'Cloudflare Email Routing';
    if (/iphmx\.com|barracudanetworks/.test(joined)) return 'Cisco / Barracuda Secure Email';
    return 'Custom / Self-Hosted';
}

export function parseSpfRecord(txtRecords = []) {
    const spfRecords = txtRecords.filter((t) => /^v=spf1(?:\s|$)/i.test(t.trim()));
    if (spfRecords.length === 0) {
        return {
            present: false,
            multipleRecords: false,
            raw: null,
            qualifier: 'missing',
            allMechanism: null,
            includes: [],
            ipMechanismsCount: 0,
            estimatedDnsLookups: 0,
            exceedsLookupLimit: false,
            redirect: null,
        };
    }

    const raw = spfRecords[0].trim();
    const tokens = raw.split(/\s+/).slice(1);
    const includes = [];
    let ipMechanismsCount = 0;
    let estimatedDnsLookups = 0;
    let redirect = null;
    let allMechanism = null;

    for (const token of tokens) {
        const lower = token.toLowerCase();
        if (/^[+\-~?]?all$/.test(lower)) {
            allMechanism = lower;
        } else if (lower.startsWith('include:') || /^[+\-~?]include:/.test(lower)) {
            includes.push(token.replace(/^[+\-~?]?include:/i, ''));
            estimatedDnsLookups += 1;
        } else if (lower.startsWith('redirect=')) {
            redirect = token.slice('redirect='.length);
            estimatedDnsLookups += 1;
        } else if (/^[+\-~?]?(?:a|mx|ptr|exists)(?:[:/]|$)/.test(lower)) {
            estimatedDnsLookups += 1;
        } else if (/^[+\-~?]?(?:ip4|ip6):/.test(lower)) {
            ipMechanismsCount += 1;
        }
    }

    let qualifier = 'none';
    if (allMechanism === '-all') qualifier = 'hardfail';
    else if (allMechanism === '~all') qualifier = 'softfail';
    else if (allMechanism === '?all') qualifier = 'neutral';
    else if (allMechanism === '+all' || allMechanism === 'all') qualifier = 'pass_all';
    else if (redirect) qualifier = 'redirect';

    return {
        present: true,
        multipleRecords: spfRecords.length > 1,
        raw,
        qualifier,
        allMechanism,
        includes,
        ipMechanismsCount,
        estimatedDnsLookups,
        exceedsLookupLimit: estimatedDnsLookups > 10,
        redirect,
    };
}

export function parseDmarcRecord(txtRecords = []) {
    const dmarcRecords = txtRecords.filter((t) => /^v=dmarc1\s*;/i.test(t.trim()));
    if (dmarcRecords.length === 0) {
        return {
            present: false,
            multipleRecords: false,
            raw: null,
            policy: 'missing',
            subdomainPolicy: null,
            pct: null,
            adkim: null,
            aspf: null,
            rua: [],
            ruf: [],
        };
    }

    const raw = dmarcRecords[0].trim();
    const tags = {};
    for (const part of raw.split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim().toLowerCase();
        const v = part.slice(idx + 1).trim();
        if (k) tags[k] = v;
    }

    const policy = (tags.p || 'none').toLowerCase();
    const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
    const pct = tags.pct !== undefined ? clampInt(tags.pct, 0, 100, 100) : 100;

    return {
        present: true,
        multipleRecords: dmarcRecords.length > 1,
        raw,
        policy,
        subdomainPolicy,
        pct,
        adkim: tags.adkim ? tags.adkim.toLowerCase() : 'r',
        aspf: tags.aspf ? tags.aspf.toLowerCase() : 'r',
        rua: tags.rua ? tags.rua.split(',').map((s) => s.trim()).filter(Boolean) : [],
        ruf: tags.ruf ? tags.ruf.split(',').map((s) => s.trim()).filter(Boolean) : [],
    };
}

export function parseCaaRecords(answers = []) {
    const parsed = [];
    for (const ans of answers) {
        if (ans.type !== 257 && String(ans.type).toUpperCase() !== 'CAA') continue;
        const raw = String(ans.data || '').trim();
        // Format: `0 issue "letsencrypt.org"` or hex-escaped
        const m = raw.match(/^(\d+)\s+([a-z0-9-]+)\s+"?([^"]*)"?$/i);
        if (m) {
            parsed.push({
                flags: Number.parseInt(m[1], 10),
                tag: m[2].toLowerCase(),
                value: m[3],
            });
        } else if (raw) {
            parsed.push({ flags: 0, tag: 'raw', value: raw });
        }
    }
    return {
        present: parsed.length > 0,
        records: parsed,
        authorizedCas: [...new Set(parsed.filter((r) => r.tag === 'issue' || r.tag === 'issuewild').map((r) => r.value).filter(Boolean))],
        hasIodef: parsed.some((r) => r.tag === 'iodef'),
    };
}

export function computeSpoofingRisk({ spf, dmarc, caa, dnssec, mx }) {
    let risk = 0;
    const findings = [];

    // DMARC evaluation (max 40 risk points)
    if (!dmarc.present) {
        risk += 35;
        findings.push({ severity: 'HIGH', control: 'DMARC', message: 'No DMARC TXT record found at _dmarc; domain is vulnerable to direct email spoofing.' });
    } else {
        if (dmarc.multipleRecords) {
            risk += 10;
            findings.push({ severity: 'MEDIUM', control: 'DMARC', message: 'Multiple DMARC records detected; RFC 7489 requires exactly one.' });
        }
        if (dmarc.policy === 'none') {
            risk += 20;
            findings.push({ severity: 'MEDIUM', control: 'DMARC', message: 'DMARC is in monitor-only mode (p=none); spoofed emails are not blocked.' });
        } else if (dmarc.policy === 'quarantine') {
            risk += 8;
            findings.push({ severity: 'LOW', control: 'DMARC', message: 'DMARC policy is p=quarantine; upgrade to p=reject for maximum protection.' });
        } else if (dmarc.policy === 'reject') {
            if (dmarc.pct !== null && dmarc.pct < 100) {
                risk += 8;
                findings.push({ severity: 'LOW', control: 'DMARC', message: `DMARC p=reject only applies to pct=${dmarc.pct}% of messages.` });
            }
        }
        if (dmarc.rua.length === 0) {
            risk += 5;
            findings.push({ severity: 'INFO', control: 'DMARC', message: 'No DMARC aggregate reporting URI (rua=) configured.' });
        }
    }

    // SPF evaluation (max 35 risk points)
    if (!spf.present) {
        risk += 30;
        findings.push({ severity: 'HIGH', control: 'SPF', message: 'No SPF TXT record found; receiving servers cannot validate authorized senders.' });
    } else {
        if (spf.multipleRecords) {
            risk += 15;
            findings.push({ severity: 'HIGH', control: 'SPF', message: 'Multiple v=spf1 records present; causes PermError in SPF validators.' });
        }
        if (spf.qualifier === 'pass_all') {
            risk += 30;
            findings.push({ severity: 'CRITICAL', control: 'SPF', message: 'SPF ends with +all, authorizing the entire internet to spoof this domain.' });
        } else if (spf.qualifier === 'neutral') {
            risk += 15;
            findings.push({ severity: 'MEDIUM', control: 'SPF', message: 'SPF uses neutral ?all qualifier instead of ~all or -all.' });
        } else if (spf.qualifier === 'softfail') {
            risk += 5;
            findings.push({ severity: 'INFO', control: 'SPF', message: 'SPF uses softfail (~all); consider tightening to -all once all senders are verified.' });
        } else if (spf.qualifier === 'none') {
            risk += 12;
            findings.push({ severity: 'MEDIUM', control: 'SPF', message: 'SPF has no explicit all or redirect mechanism.' });
        }
        if (spf.exceedsLookupLimit) {
            risk += 10;
            findings.push({ severity: 'MEDIUM', control: 'SPF', message: `SPF has ${spf.estimatedDnsLookups} direct DNS lookup mechanisms (RFC 7208 limit is 10).` });
        }
    }

    // CAA evaluation (10 risk points)
    if (!caa.present) {
        risk += 10;
        findings.push({ severity: 'LOW', control: 'CAA', message: 'No CAA DNS records found to restrict which CAs may issue TLS certificates.' });
    }

    // DNSSEC evaluation (10 risk points)
    if (!dnssec.validated) {
        risk += 10;
        findings.push({ severity: 'LOW', control: 'DNSSEC', message: 'DNSSEC is not signed/validated (AD=false, no DS record).' });
    }

    // Null MX bonus check: if domain sends no email (`0 .` MX) and has strict SPF/DMARC, note parked posture
    if (mx.length === 1 && mx[0].exchange === '.') {
        findings.push({ severity: 'INFO', control: 'MX', message: 'Null MX (RFC 7505) configured, declaring this domain does not accept inbound mail.' });
    }

    const spoofingRiskScore = Math.min(100, Math.max(0, Math.round(risk)));
    let securityGrade = 'F';
    if (spoofingRiskScore <= 10) securityGrade = 'A+';
    else if (spoofingRiskScore <= 20) securityGrade = 'A';
    else if (spoofingRiskScore <= 35) securityGrade = 'B';
    else if (spoofingRiskScore <= 55) securityGrade = 'C';
    else if (spoofingRiskScore <= 75) securityGrade = 'D';

    return { spoofingRiskScore, securityGrade, findings };
}

async function queryDoh(name, type, { fetchImpl = fetch, timeoutMs = 6000 } = {}) {
    const googleUrl = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const primary = await fetchJsonSafe(googleUrl, { headers: { Accept: 'application/dns-json' } }, { fetchImpl, timeoutMs });
    if (primary.ok && primary.data && typeof primary.data.Status === 'number') {
        return { ok: true, provider: 'google-doh', data: primary.data };
    }

    const cfUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const fallback = await fetchJsonSafe(cfUrl, { headers: { Accept: 'application/dns-json' } }, { fetchImpl, timeoutMs });
    if (fallback.ok && fallback.data && typeof fallback.data.Status === 'number') {
        return { ok: true, provider: 'cloudflare-doh', data: fallback.data };
    }

    return {
        ok: false,
        provider: 'unavailable',
        data: null,
        error: primary.error || fallback.error || 'DoH query failed',
    };
}

async function auditSingleDomain(domain, { checkDkim, dkimSelectors, fetchImpl }) {
    const [mxRes, txtRes, dmarcRes, caaRes, dsRes] = await Promise.all([
        queryDoh(domain, 'MX', { fetchImpl }),
        queryDoh(domain, 'TXT', { fetchImpl }),
        queryDoh(`_dmarc.${domain}`, 'TXT', { fetchImpl }),
        queryDoh(domain, 'CAA', { fetchImpl }),
        queryDoh(domain, 'DS', { fetchImpl }),
    ]);

    const dohProvider = mxRes.provider !== 'unavailable' ? mxRes.provider : (txtRes.provider || 'unavailable');

    // Parse MX
    const mxAnswers = (mxRes.data?.Answer || []).filter((a) => a.type === 15);
    const mx = mxAnswers.map((a) => {
        const parts = String(a.data || '').trim().split(/\s+/);
        const priority = Number.parseInt(parts[0], 10);
        const rawExchange = parts.slice(1).join(' ');
        const exchange = rawExchange === '.' ? '.' : rawExchange.replace(/\.$/, '').toLowerCase();
        return {
            priority: Number.isFinite(priority) ? priority : 0,
            exchange,
            ttl: a.TTL ?? null,
        };
    }).sort((a, b) => a.priority - b.priority);

    // Parse root TXT & SPF
    const rootTxts = (txtRes.data?.Answer || [])
        .filter((a) => a.type === 16)
        .map((a) => unquoteTxtData(a.data));
    const spf = parseSpfRecord(rootTxts);

    // Parse DMARC
    const dmarcTxts = (dmarcRes.data?.Answer || [])
        .filter((a) => a.type === 16)
        .map((a) => unquoteTxtData(a.data));
    const dmarc = parseDmarcRecord(dmarcTxts);

    // Parse CAA
    const caa = parseCaaRecords(caaRes.data?.Answer || []);

    // Parse DNSSEC
    const dsRecords = (dsRes.data?.Answer || []).filter((a) => a.type === 43).map((a) => String(a.data || ''));
    const adFlag = Boolean(mxRes.data?.AD || txtRes.data?.AD || dsRes.data?.AD);
    const dnssec = {
        validated: adFlag || dsRecords.length > 0,
        adFlag,
        hasDsRecord: dsRecords.length > 0,
        dsCount: dsRecords.length,
    };

    // Optional DKIM selector probes
    let dkim = null;
    if (checkDkim) {
        const selectors = (dkimSelectors && dkimSelectors.length > 0 ? dkimSelectors : DEFAULT_DKIM_SELECTORS).slice(0, 6);
        const probes = await Promise.all(
            selectors.map(async (selector) => {
                const cleanSel = String(selector).trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
                if (!cleanSel) return null;
                const r = await queryDoh(`${cleanSel}._domainkey.${domain}`, 'TXT', { fetchImpl, timeoutMs: 4500 });
                const txts = (r.data?.Answer || []).filter((a) => a.type === 16).map((a) => unquoteTxtData(a.data));
                const dkimRec = txts.find((t) => /v=dkim1|p=/i.test(t)) || null;
                return { selector: cleanSel, found: Boolean(dkimRec), hasPublicKey: Boolean(dkimRec && /p=[a-z0-9+/=]{16,}/i.test(dkimRec)) };
            })
        );
        const validProbes = probes.filter(Boolean);
        dkim = {
            selectorsChecked: validProbes.length,
            selectorsFound: validProbes.filter((p) => p.found).map((p) => p.selector),
            probes: validProbes,
        };
    }

    const { spoofingRiskScore, securityGrade, findings } = computeSpoofingRisk({ spf, dmarc, caa, dnssec, mx });

    return {
        domain,
        dohProvider,
        mailProvider: detectMailProvider(mx),
        spoofingRiskScore,
        securityGrade,
        mx,
        spf,
        dmarc,
        caa,
        dnssec,
        ...(dkim ? { dkim } : {}),
        findings,
    };
}

function buildMarkdownBrief(result) {
    const lines = [
        '# Domain DNS & Email Security Posture Audit',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Domains Audited**: ${result.summary.domainsAudited}/${result.summary.domainsRequested}`,
        `- **Avg Spoofing Risk Score**: ${result.summary.avgSpoofingRiskScore}/100 (0 = hardened, 100 = high spoofing risk)`,
        `- **DNSSEC Enabled**: ${result.summary.dnssecEnabledCount}/${result.summary.domainsAudited}`,
        '',
        '## Domain Posture Summary',
        '',
        '| Domain | Grade | Risk Score | Mail Provider | SPF | DMARC | CAA | DNSSEC |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |',
    ];

    for (const d of result.domains) {
        const spfLabel = d.spf.present ? d.spf.qualifier : 'missing';
        const dmarcLabel = d.dmarc.present ? `p=${d.dmarc.policy}` : 'missing';
        const caaLabel = d.caa.present ? `${d.caa.authorizedCas.length || d.caa.records.length} rec` : 'none';
        const dnssecLabel = d.dnssec.validated ? 'Validated' : 'Unsigned';
        lines.push(`| ${d.domain} | **${d.securityGrade}** | ${d.spoofingRiskScore}/100 | ${d.mailProvider} | ${spfLabel} | ${dmarcLabel} | ${caaLabel} | ${dnssecLabel} |`);
    }

    for (const d of result.domains) {
        lines.push('', `### ${d.domain} (Grade ${d.securityGrade}, Risk ${d.spoofingRiskScore}/100)`);
        if (d.spf.raw) lines.push(`- **SPF**: \`${d.spf.raw}\` (${d.spf.estimatedDnsLookups}/10 lookups)`);
        if (d.dmarc.raw) lines.push(`- **DMARC**: \`${d.dmarc.raw}\``);
        if (d.caa.authorizedCas.length > 0) lines.push(`- **CAA Authorized CAs**: ${d.caa.authorizedCas.join(', ')}`);
        if (d.findings.length === 0) {
            lines.push('- **Findings**: No critical spoofing gaps detected.');
        } else {
            for (const f of d.findings) {
                lines.push(`- **[${f.severity}] ${f.control}**: ${f.message}`);
            }
        }
    }

    return lines.join('\n');
}

export async function runDnsEmailSecurity(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    const inputDomains = Array.isArray(rawInput.domains)
        ? rawInput.domains
        : (rawInput.domain ? [rawInput.domain] : []);

    if (inputDomains.length === 0) {
        throw new Error('Input requires "domains" (non-empty array of domain strings) or "domain" string.');
    }

    const normalizedDomains = [...new Set(inputDomains.slice(0, 10).map(normalizeDomain))];
    const checkDkim = Boolean(rawInput.checkDkim || (Array.isArray(rawInput.dkimSelectors) && rawInput.dkimSelectors.length > 0));
    const dkimSelectors = Array.isArray(rawInput.dkimSelectors) ? rawInput.dkimSelectors.slice(0, 6) : [];
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');

    const domains = await Promise.all(
        normalizedDomains.map((domain) => auditSingleDomain(domain, { checkDkim, dkimSelectors, fetchImpl }))
    );

    const avgSpoofingRiskScore = domains.length > 0
        ? Number((domains.reduce((sum, d) => sum + d.spoofingRiskScore, 0) / domains.length).toFixed(1))
        : 0;

    const summary = {
        domainsRequested: normalizedDomains.length,
        domainsAudited: domains.length,
        avgSpoofingRiskScore,
        highRiskDomains: domains.filter((d) => d.spoofingRiskScore >= 50).length,
        dnssecEnabledCount: domains.filter((d) => d.dnssec.validated).length,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        domains,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
