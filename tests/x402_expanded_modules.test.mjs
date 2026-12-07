import test from 'node:test';
import assert from 'node:assert/strict';

import { createX402GatewayServer } from '../src/x402_gateway/server.js';
import { decodeBase64Json } from '../src/x402_gateway/middleware.js';
import { createVercelHandler } from '../api/index.js';
import {
    computeSpoofingRisk,
    parseDmarcRecord,
    parseSpfRecord,
    runDnsEmailSecurity,
} from '../src/x402_gateway/modules/dns_email_security.js';
import {
    normalizePackageSpec,
    runPkgSupplyChain,
} from '../src/x402_gateway/modules/pkg_supply_chain.js';
import {
    isLeiCode,
    normalizeCompanyName,
    runEntityCompliance,
} from '../src/x402_gateway/modules/entity_compliance.js';
import {
    computeChainConcentration,
    computeTvlChanges,
    runDefiProtocolRisk,
} from '../src/x402_gateway/modules/defi_protocol_risk.js';
import {
    parseArxivAtomXml,
    reconstructOpenAlexAbstract,
    runArxivOpenAlexIntel,
} from '../src/x402_gateway/modules/arxiv_openalex_intel.js';
import {
    parseDebtToPenny,
    parseTreasuryRates,
    parseWorldBankIndicatorResponse,
    runUsMacroTreasury,
} from '../src/x402_gateway/modules/us_macro_treasury.js';
import {
    assertSafePublicUrl,
    isBlockedIp,
    runWebpageMarkdown,
} from '../src/x402_gateway/modules/webpage_markdown.js';

const FIXED_NOW_MS = Date.parse('2026-12-06T00:00:00.000Z');
const TEST_WALLET = '0x111122223333444455556666777788889999AaBb';
const TEST_TOKEN = 'expanded-unit-secret-402';

function makeMockResp(data, status = 200, headers = {}) {
    const headerMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: {
            get: (k) => headerMap.get(String(k).toLowerCase()) ?? null,
        },
        json: async () => data,
        text: async () => (typeof data === 'string' ? data : JSON.stringify(data)),
    };
}

// =========================================================================
// 4. DNS & Email Security Posture Auditor
// =========================================================================

test('dns_email_security: parses SPF/DMARC/CAA/DNSSEC accurately and scores hardened vs vulnerable domains', async () => {
    const mockFetch = async (url) => {
        const u = new URL(url);
        const name = u.searchParams.get('name');
        const type = u.searchParams.get('type');

        if (name === 'secure.example.com') {
            if (type === 'MX') return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 15, TTL: 300, data: '10 aspmx.l.google.com.' }] });
            if (type === 'TXT') return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 16, TTL: 300, data: '"v=spf1 include:_spf.google.com -all"' }] });
            if (type === 'CAA') return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 257, TTL: 300, data: '0 issue "letsencrypt.org"' }] });
            if (type === 'DS') return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 43, TTL: 300, data: '12345 13 2 ABCDEF' }] });
        }
        if (name === '_dmarc.secure.example.com' && type === 'TXT') {
            return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 16, TTL: 300, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@secure.example.com; adkim=s; aspf=s"' }] });
        }
        if (name === 'google._domainkey.secure.example.com' && type === 'TXT') {
            return makeMockResp({ Status: 0, AD: true, Answer: [{ type: 16, TTL: 300, data: '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"' }] });
        }

        if (name === 'weak.example.org') {
            if (type === 'MX') return makeMockResp({ Status: 0, AD: false, Answer: [{ type: 15, TTL: 300, data: '10 mail.weak.example.org.' }] });
            if (type === 'TXT') return makeMockResp({ Status: 0, AD: false, Answer: [{ type: 16, TTL: 300, data: '"v=spf1 +all"' }] });
            if (type === 'CAA') return makeMockResp({ Status: 0, AD: false, Answer: [] });
            if (type === 'DS') return makeMockResp({ Status: 0, AD: false, Answer: [] });
        }
        if (name === '_dmarc.weak.example.org' && type === 'TXT') {
            return makeMockResp({ Status: 3, AD: false });
        }

        return makeMockResp({ Status: 3, AD: false });
    };

    const res = await runDnsEmailSecurity(
        { domains: ['secure.example.com', 'weak.example.org'], dkimSelectors: ['google'] },
        { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS }
    );

    assert.equal(res.summary.domainsAudited, 2);
    assert.equal(res.summary.dnssecEnabledCount, 1);
    assert.equal(res.summary.highRiskDomains, 1);

    const secure = res.domains[0];
    assert.equal(secure.securityGrade, 'A+');
    assert.equal(secure.spoofingRiskScore, 0);
    assert.equal(secure.mailProvider, 'Google Workspace');
    assert.equal(secure.spf.qualifier, 'hardfail');
    assert.equal(secure.dmarc.policy, 'reject');
    assert.equal(secure.caa.present, true);
    assert.equal(secure.dnssec.validated, true);
    assert.deepEqual(secure.dkim.selectorsFound, ['google']);

    const weak = res.domains[1];
    assert.equal(weak.securityGrade, 'F');
    assert.ok(weak.spoofingRiskScore >= 80);
    assert.equal(weak.spf.qualifier, 'pass_all');
    assert.equal(weak.dmarc.present, false);
    assert.ok(res.markdown.includes('secure.example.com'));
    assert.ok(res.markdown.includes('weak.example.org'));
});

test('dns_email_security: falls back to Cloudflare DoH when Google DoH fails & validates SPF lookup limit', async () => {
    const spf = parseSpfRecord([
        'v=spf1 include:a.co include:b.co include:c.co include:d.co include:e.co include:f.co include:g.co include:h.co include:i.co include:j.co include:k.co ~all',
    ]);
    assert.equal(spf.estimatedDnsLookups, 11);
    assert.equal(spf.exceedsLookupLimit, true);

    const dmarc = parseDmarcRecord(['v=DMARC1; p=quarantine; pct=50; rua=mailto:a@b.com']);
    assert.equal(dmarc.policy, 'quarantine');
    assert.equal(dmarc.pct, 50);

    const risk = computeSpoofingRisk({ spf, dmarc, caa: { present: false }, dnssec: { validated: false }, mx: [] });
    assert.ok(risk.findings.some((f) => f.message.includes('RFC 7208')));

    let cloudflareHit = false;
    const fallbackFetch = async (url) => {
        if (url.includes('dns.google')) {
            return makeMockResp({}, 503);
        }
        if (url.includes('cloudflare-dns.com')) {
            cloudflareHit = true;
            return makeMockResp({ Status: 0, AD: true, Answer: [] });
        }
        return makeMockResp({}, 404);
    };

    const res = await runDnsEmailSecurity({ domain: 'example.com' }, { fetchImpl: fallbackFetch, nowImpl: () => FIXED_NOW_MS });
    assert.equal(cloudflareHit, true);
    assert.equal(res.domains[0].dohProvider, 'cloudflare-doh');
    await assert.rejects(() => runDnsEmailSecurity({ domains: ['not a valid domain!'] }, { fetchImpl: fallbackFetch }), /Invalid domain/i);
});

// =========================================================================
// 5. Open-Source Package Supply-Chain & CVE Risk Auditor
// =========================================================================

test('pkg_supply_chain: audits npm + PyPI packages with live OSV.dev CVEs, deprecation, and cadence', async () => {
    assert.deepEqual(normalizePackageSpec('npm:@scope/lib@1.2.3'), {
        ecosystem: 'npm',
        osvEcosystem: 'npm',
        name: '@scope/lib',
        version: '1.2.3',
    });
    assert.deepEqual(normalizePackageSpec('pypi:requests==2.32.3'), {
        ecosystem: 'pypi',
        osvEcosystem: 'PyPI',
        name: 'requests',
        version: '2.32.3',
    });

    const mockFetch = async (url, init) => {
        if (url === 'https://registry.npmjs.org/legacy-pkg/1.0.0') {
            return makeMockResp({
                name: 'legacy-pkg',
                version: '1.0.0',
                license: 'MIT',
                deprecated: 'Please migrate to modern-pkg',
                maintainers: [{ name: 'alice' }],
                dependencies: { a: '1.0.0', b: '2.0.0' },
                description: 'A deprecated test package',
            });
        }
        if (url === 'https://registry.npmjs.org/legacy-pkg') {
            return makeMockResp({
                'dist-tags': { latest: '1.2.0' },
                time: {
                    '1.0.0': '2022-01-01T00:00:00.000Z',
                    '1.2.0': '2023-01-01T00:00:00.000Z',
                },
                versions: { '1.0.0': {}, '1.2.0': {} },
            });
        }
        if (url === 'https://pypi.org/pypi/requests/json') {
            return makeMockResp({
                info: {
                    name: 'requests',
                    version: '2.32.3',
                    license: 'Apache-2.0',
                    summary: 'Python HTTP for Humans.',
                    author: 'Kenneth Reitz',
                    requires_dist: ['urllib3>=1.21.1', 'certifi>=2017.4.17'],
                    project_urls: { Source: 'https://github.com/psf/requests' },
                },
                releases: {
                    '2.31.0': [{ upload_time_iso_8601: '2025-05-01T00:00:00Z', yanked: false }],
                    '2.32.3': [{ upload_time_iso_8601: '2026-10-01T00:00:00Z', yanked: false }],
                },
            });
        }
        if (url === 'https://api.osv.dev/v1/query') {
            const body = JSON.parse(init.body);
            if (body.package.name === 'legacy-pkg') {
                return makeMockResp({
                    vulns: [
                        {
                            id: 'GHSA-xxxx-1111-2222',
                            aliases: ['CVE-2026-99999'],
                            summary: 'Remote code execution in legacy-pkg parser',
                            database_specific: { severity: 'CRITICAL' },
                            affected: [{ ranges: [{ events: [{ introduced: '0' }, { fixed: '1.2.1' }] }] }],
                            references: [{ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-xxxx-1111-2222' }],
                        },
                    ],
                });
            }
            return makeMockResp({ vulns: [] });
        }
        return makeMockResp({}, 404);
    };

    const res = await runPkgSupplyChain(
        {
            packages: [
                { ecosystem: 'npm', name: 'legacy-pkg', version: '1.0.0' },
                'pypi:requests',
            ],
        },
        { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS }
    );

    assert.equal(res.summary.packagesAudited, 2);
    assert.equal(res.summary.totalVulnerabilities, 1);
    assert.equal(res.summary.criticalOrHighVulns, 1);
    assert.equal(res.summary.deprecatedCount, 1);

    const npmPkg = res.packages[0];
    assert.equal(npmPkg.deprecated, true);
    assert.equal(npmPkg.riskLevel, 'CRITICAL');
    assert.equal(npmPkg.vulnerabilities.items[0].cveIds[0], 'CVE-2026-99999');
    assert.equal(npmPkg.vulnerabilities.items[0].fixedVersions[0], '1.2.1');

    const pyPkg = res.packages[1];
    assert.equal(pyPkg.license, 'Apache-2.0');
    assert.equal(pyPkg.riskLevel, 'LOW');
    assert.equal(pyPkg.vulnerabilities.total, 0);
    assert.ok(res.markdown.includes('legacy-pkg'));
    assert.ok(res.markdown.includes('requests'));
});

// =========================================================================
// 6. Corporate KYB & LEI Compliance Lookup
// =========================================================================

test('entity_compliance: verifies GLEIF LEI record, parent/child hierarchy, and SEC EDGAR public issuer cross-check', async () => {
    assert.equal(isLeiCode('HWUPKR0MPOU8FGXBT394'), true);
    assert.equal(isLeiCode('Apple Inc.'), false);
    assert.equal(normalizeCompanyName('Apple Inc.'), 'apple');

    const mockFetch = async (url) => {
        if (url.includes('/lei-records/HWUPKR0MPOU8FGXBT394/direct-parent')) {
            return makeMockResp({}, 404); // Top-level entity
        }
        if (url.includes('/lei-records/HWUPKR0MPOU8FGXBT394/ultimate-parent')) {
            return makeMockResp({}, 404);
        }
        if (url.includes('/lei-records/HWUPKR0MPOU8FGXBT394/direct-children')) {
            return makeMockResp({
                meta: { pagination: { total: 2 } },
                data: [
                    {
                        id: '549300CHILD000000001',
                        attributes: { entity: { legalName: { name: 'Apple Operations International' }, jurisdiction: 'IE', status: 'ACTIVE' } },
                    },
                ],
            });
        }
        if (url.endsWith('/lei-records/HWUPKR0MPOU8FGXBT394')) {
            return makeMockResp({
                data: {
                    id: 'HWUPKR0MPOU8FGXBT394',
                    attributes: {
                        lei: 'HWUPKR0MPOU8FGXBT394',
                        entity: {
                            legalName: { name: 'Apple Inc.' },
                            status: 'ACTIVE',
                            jurisdiction: 'US-CA',
                            legalAddress: { addressLines: ['One Apple Park Way'], city: 'Cupertino', region: 'US-CA', country: 'US' },
                        },
                        registration: {
                            status: 'ISSUED',
                            corroborationLevel: 'FULLY_CORROBORATED',
                            initialRegistrationDate: '2012-06-06T00:00:00Z',
                            nextRenewalDate: '2027-06-06T00:00:00Z',
                        },
                    },
                },
            });
        }
        if (url.includes('company_tickers.json')) {
            return makeMockResp({
                '0': { cik_str: 320193, ticker: 'AAPL', title: 'Apple Inc.' },
            });
        }
        return makeMockResp({}, 404);
    };

    const res = await runEntityCompliance(
        { lei: 'HWUPKR0MPOU8FGXBT394' },
        { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS }
    );

    assert.equal(res.summary.matchesFound, 1);
    assert.equal(res.summary.activeEntities, 1);
    assert.equal(res.summary.secPublicMatches, 1);
    assert.equal(res.summary.primaryLei, 'HWUPKR0MPOU8FGXBT394');

    const primary = res.matches[0];
    assert.equal(primary.standing, 'GOOD_STANDING');
    assert.equal(primary.secEdgarMatch.matched, true);
    assert.equal(primary.secEdgarMatch.ticker, 'AAPL');
    assert.equal(primary.secEdgarMatch.cik, '0000320193');
    assert.equal(primary.parentChild.directChildrenCount, 2);
    assert.ok(res.markdown.includes('HWUPKR0MPOU8FGXBT394'));
    assert.ok(res.markdown.includes('AAPL'));
});

// =========================================================================
// 7. DeFi Protocol TVL, Chain Concentration & Yield Risk Intelligence
// =========================================================================

test('defi_protocol_risk: computes 7d/30d TVL deltas, HHI chain concentration, and yield pool risk', async () => {
    const baseTs = 1796000000;
    const tvlSeries = [
        { date: baseTs - 31 * 86400, totalLiquidityUSD: 10_000_000_000 },
        { date: baseTs - 8 * 86400, totalLiquidityUSD: 12_000_000_000 },
        { date: baseTs, totalLiquidityUSD: 15_000_000_000 },
    ];
    const tvlStats = computeTvlChanges(tvlSeries);
    assert.equal(tvlStats.change7dPct, 25);
    assert.equal(tvlStats.change30dPct, 50);

    const conc = computeChainConcentration({
        Ethereum: 10_000_000_000,
        Base: 3_000_000_000,
        Arbitrum: 2_000_000_000,
        borrowed: 6_000_000_000,
        'Ethereum-borrowed': 4_000_000_000,
    });
    assert.equal(conc.chainCount, 3);
    assert.equal(conc.topChain, 'Ethereum');
    assert.equal(conc.borrowedUsd, 6_000_000_000);

    const mockFetch = async (url) => {
        if (url === 'https://api.llama.fi/protocol/aave') {
            return makeMockResp({
                name: 'AAVE',
                symbol: 'AAVE',
                category: 'Lending',
                audits: '2',
                audit_links: ['https://github.com/aave/aave-v3-core/tree/master/audits'],
                tvl: tvlSeries,
                currentChainTvls: {
                    Ethereum: 10_000_000_000,
                    Base: 3_000_000_000,
                    Arbitrum: 2_000_000_000,
                    borrowed: 6_000_000_000,
                },
            });
        }
        if (url === 'https://yields.llama.fi/pools') {
            return makeMockResp({
                data: [
                    { pool: 'p1', project: 'aave-v3', chain: 'Base', symbol: 'USDC', tvlUsd: 450_000_000, apy: 5.4, apyBase: 5.1, apyReward: 0.3, stablecoin: true, ilRisk: 'no', exposure: 'single' },
                    { pool: 'p2', project: 'other-dex', chain: 'Ethereum', symbol: 'ETH-USDC', tvlUsd: 900_000_000, apy: 12.0 },
                ],
            });
        }
        return makeMockResp({}, 404);
    };

    const res = await runDefiProtocolRisk({ protocol: 'aave' }, { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS });
    assert.equal(res.summary.protocolsAnalyzed, 1);
    assert.equal(res.summary.totalPoolsReturned, 1);
    assert.equal(res.protocols[0].tvl.change7dPct, 25);
    assert.equal(res.protocols[0].topPools[0].chain, 'Base');
    assert.equal(res.protocols[0].riskLevel, 'LOW');
    assert.ok(res.markdown.includes('AAVE'));
});

// =========================================================================
// 8. Technical Literature & Prior-Art Intelligence (OpenAlex + arXiv)
// =========================================================================

test('arxiv_openalex_intel: merges OpenAlex + arXiv Atom XML, deduplicates, and computes citation velocity', async () => {
    const abs = reconstructOpenAlexAbstract({ Fast: [0], decoding: [1], for: [2], LLMs: [3] });
    assert.equal(abs, 'Fast decoding for LLMs');

    const sampleAtom = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>http://arxiv.org/abs/2401.12345v2</id>
    <published>2024-01-22T18:00:00Z</published>
    <title>Speculative Decoding at Scale</title>
    <summary>We accelerate LLM inference by 3x without accuracy degradation.</summary>
    <author><name>Jane Researcher</name></author>
    <category term="cs.CL"/>
    <link title="pdf" href="https://arxiv.org/pdf/2401.12345v2.pdf"/>
  </entry>
  <entry>
    <id>http://arxiv.org/abs/2502.54321v1</id>
    <published>2025-02-10T12:00:00Z</published>
    <title>Zero-Copy KV Cache Compression</title>
    <summary>Compressing KV caches for long-context transformers.</summary>
    <author><name>Alex Systems</name></author>
    <category term="cs.LG"/>
  </entry>
</feed>`;
    const parsedAtom = parseArxivAtomXml(sampleAtom);
    assert.equal(parsedAtom.length, 2);
    assert.equal(parsedAtom[0].arxivId, '2401.12345');

    const mockFetch = async (url) => {
        if (url.includes('api.openalex.org/works')) {
            return makeMockResp({
                results: [
                    {
                        id: 'https://openalex.org/W123',
                        display_name: 'Speculative Decoding at Scale',
                        publication_year: 2024,
                        publication_date: '2024-01-22',
                        cited_by_count: 300,
                        counts_by_year: [{ year: 2026, cited_by_count: 150 }, { year: 2025, cited_by_count: 120 }],
                        authorships: [
                            { author: { display_name: 'Jane Researcher' }, institutions: [{ display_name: 'Stanford University' }] },
                        ],
                        open_access: { is_oa: true, oa_url: 'https://arxiv.org/abs/2401.12345' },
                        abstract_inverted_index: { Speculative: [0], decoding: [1], accelerates: [2], inference: [3] },
                    },
                ],
            });
        }
        if (url.includes('export.arxiv.org/api/query')) {
            return makeMockResp(sampleAtom, 200, { 'content-type': 'application/atom+xml' });
        }
        return makeMockResp({}, 404);
    };

    const res = await runArxivOpenAlexIntel(
        { query: 'speculative decoding', sortBy: 'citations', maxResults: 5 },
        { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS }
    );

    // 1 OpenAlex + 2 arXiv with 1 duplicate merged => 2 total papers
    assert.equal(res.summary.totalPapers, 2);
    assert.equal(res.papers[0].title, 'Speculative Decoding at Scale');
    assert.deepEqual(res.papers[0].sources.sort(), ['arxiv', 'openalex']);
    assert.equal(res.papers[0].citedByCount, 300);
    assert.equal(res.papers[0].pdfUrl, 'https://arxiv.org/abs/2401.12345');
    assert.equal(res.topInstitutions[0].institution, 'Stanford University');
    assert.ok(res.markdown.includes('Stanford University'));
});

// =========================================================================
// 9. US Treasury Yield/Debt & World Bank Macro Intelligence
// =========================================================================

test('us_macro_treasury: parses Treasury interest rates, Debt-to-the-Penny delta, and World Bank YoY indicators', async () => {
    const rates = parseTreasuryRates([
        { record_date: '2026-11-30', security_type_desc: 'Marketable', security_desc: 'Treasury Bills', avg_interest_rate_amt: '4.125' },
        { record_date: '2026-11-30', security_type_desc: 'Interest-bearing Debt', security_desc: 'Total Interest-bearing Debt', avg_interest_rate_amt: '3.345' },
        { record_date: '2026-10-31', security_type_desc: 'Marketable', security_desc: 'Treasury Bills', avg_interest_rate_amt: '4.250' },
    ]);
    assert.equal(rates.latestRecordDate, '2026-11-30');
    assert.equal(rates.securities.length, 2);
    assert.equal(rates.totalInterestBearingRatePct, 3.345);

    const debt = parseDebtToPenny([
        { record_date: '2026-12-04', tot_pub_debt_out_amt: '36200000000000.00', debt_held_public_amt: '29000000000000.00', intragov_hold_amt: '7200000000000.00' },
        { record_date: '2026-11-04', tot_pub_debt_out_amt: '36000000000000.00', debt_held_public_amt: '28850000000000.00', intragov_hold_amt: '7150000000000.00' },
    ]);
    assert.equal(debt.periodChangeUsd, 200_000_000_000);

    const wbParsed = parseWorldBankIndicatorResponse(
        [{ page: 1 }, [
            { date: '2025', value: 2.6, indicator: { value: 'GDP growth (annual %)' }, country: { value: 'United States' } },
            { date: '2024', value: 2.8, indicator: { value: 'GDP growth (annual %)' }, country: { value: 'United States' } },
        ]],
        'NY.GDP.MKTP.KD.ZG'
    );
    assert.equal(wbParsed.latestYear, '2025');
    assert.equal(wbParsed.yoyDelta, -0.2);

    const mockFetch = async (url) => {
        if (url.includes('avg_interest_rates')) {
            return makeMockResp({
                data: [
                    { record_date: '2026-11-30', security_type_desc: 'Marketable', security_desc: 'Treasury Notes', avg_interest_rate_amt: '3.620' },
                    { record_date: '2026-11-30', security_type_desc: 'Interest-bearing Debt', security_desc: 'Total Interest-bearing Debt', avg_interest_rate_amt: '3.345' },
                ],
            });
        }
        if (url.includes('debt_to_penny')) {
            return makeMockResp({
                data: [
                    { record_date: '2026-12-04', tot_pub_debt_out_amt: '36200000000000', debt_held_public_amt: '29000000000000', intragov_hold_amt: '7200000000000' },
                    { record_date: '2026-11-04', tot_pub_debt_out_amt: '36000000000000', debt_held_public_amt: '28850000000000', intragov_hold_amt: '7150000000000' },
                ],
            });
        }
        if (url.includes('api.worldbank.org')) {
            return makeMockResp([
                { page: 1 },
                [
                    { date: '2025', value: 2.5, indicator: { value: 'Indicator Sample' }, country: { value: 'United States' } },
                    { date: '2024', value: 2.9, indicator: { value: 'Indicator Sample' }, country: { value: 'United States' } },
                ],
            ]);
        }
        return makeMockResp({}, 404);
    };

    const res = await runUsMacroTreasury({ country: 'USA' }, { fetchImpl: mockFetch, nowImpl: () => FIXED_NOW_MS });
    assert.equal(res.summary.totalInterestBearingRatePct, 3.345);
    assert.equal(res.summary.totalPublicDebtUsd, 36_200_000_000_000);
    assert.equal(res.summary.worldBankIndicatorsReturned, 4);
    assert.ok(res.markdown.includes('Treasury Notes'));
    assert.ok(res.markdown.includes('$36.20T'));
});

// =========================================================================
// 10. SSRF-Hardened Webpage-to-Markdown + Metadata Extractor
// =========================================================================

test('webpage_markdown SSRF protection strictly rejects localhost, RFC1918, link-local, metadata, IPv6 ULA, non-http(s), DNS rebinding, and private redirects', async () => {
    // Direct IP checks
    for (const badIp of [
        '127.0.0.1',
        '127.255.255.254',
        '0.0.0.0',
        '10.0.0.1',
        '172.16.0.1',
        '172.31.255.255',
        '192.168.1.1',
        '169.254.169.254',
        '100.64.0.1',
        '::1',
        '::',
        'fc00::1',
        'fd12:3456:789a::1',
        'fe80::1',
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        '::ffff:10.0.0.1',
        '64:ff9b::169.254.169.254',
    ]) {
        assert.equal(isBlockedIp(badIp), true, `IP ${badIp} MUST be blocked`);
    }

    // Known public IPs must be allowed
    for (const goodIp of ['93.184.216.34', '1.1.1.1', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946']) {
        assert.equal(isBlockedIp(goodIp), false, `Public IP ${goodIp} MUST be allowed`);
    }

    const blockedUrls = [
        'http://localhost/admin',
        'http://127.0.0.1:4020/health',
        'http://0.0.0.0/',
        'http://[::1]/secret',
        'http://[::ffff:127.0.0.1]/secret',
        'http://[::ffff:169.254.169.254]/latest/meta-data/',
        'http://[fc00::1]/internal',
        'http://[fd00::1234]/internal',
        'http://[fe80::1]/link-local',
        'http://10.0.0.5/internal',
        'http://172.16.12.1/internal',
        'http://192.168.0.1/router',
        'http://169.254.169.254/latest/meta-data/',
        'http://2130706433/', // decimal 127.0.0.1
        'http://0x7f000001/', // hex 127.0.0.1
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://api.service.localhost/',
        'http://internal-db.local/',
        'file:///etc/passwd',
        'ftp://example.com/file.txt',
        'gopher://127.0.0.1:6379/_INFO',
        'javascript:alert(1)',
        'data:text/html,<h1>hi</h1>',
        'https://user:pass@example.com/',
    ];

    let fetchWasCalled = false;
    const forbiddenFetch = async () => {
        fetchWasCalled = true;
        throw new Error('fetch MUST NOT be called for blocked SSRF URLs');
    };

    for (const url of blockedUrls) {
        await assert.rejects(
            () => runWebpageMarkdown({ url }, { fetchImpl: forbiddenFetch, dnsLookupImpl: async () => [{ address: '93.184.216.34' }] }),
            /SSRF blocked/i,
            `Expected SSRF rejection for ${url}`
        );
    }
    assert.equal(fetchWasCalled, false, 'Upstream fetch must never execute for any SSRF URL');

    // DNS rebinding / private IP resolution rejection
    await assert.rejects(
        () => assertSafePublicUrl('https://rebind.evil.test/', {
            dnsLookupImpl: async () => [{ address: '93.184.216.34' }, { address: '169.254.169.254' }],
        }),
        /resolved to private\/reserved IP/i
    );

    // HTTP 302 Redirect to cloud metadata IP MUST be blocked before following
    let redirectHops = 0;
    const redirectFetch = async (url) => {
        redirectHops += 1;
        if (url === 'https://public.example.com/start') {
            return makeMockResp('', 302, { location: 'http://169.254.169.254/latest/meta-data/' });
        }
        throw new Error('Redirect to metadata IP should never be fetched!');
    };
    await assert.rejects(
        () => runWebpageMarkdown(
            { url: 'https://public.example.com/start' },
            { fetchImpl: redirectFetch, dnsLookupImpl: async () => [{ address: '93.184.216.34' }] }
        ),
        /SSRF blocked/i
    );
    assert.equal(redirectHops, 1);
});

test('webpage_markdown extracts clean Markdown, JSON-LD, OpenGraph metadata, links, and token count from public HTML', async () => {
    const sampleHtml = `<!doctype html>
<html lang="en">
<head>
  <title>x402 Protocol Specification</title>
  <meta name="description" content="Native HTTP 402 micropayments settled in USDC on Base." />
  <meta property="og:title" content="x402 Protocol OG Title" />
  <meta property="og:type" content="article" />
  <meta name="twitter:card" content="summary_large_image" />
  <link rel="canonical" href="https://docs.example.com/x402" />
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"TechArticle","headline":"x402 Spec"}</script>
  <script>window.evil = true;</script>
</head>
<body>
  <nav><a href="/nav">Skip Navigation</a></nav>
  <main>
    <h1>HTTP 402 Micropayments</h1>
    <p>AI agents pay <strong>$0.02 USDC</strong> per tool call on <a href="/base">Base Mainnet</a> and <a href="https://external.org/spec">External Spec</a>.</p>
    <ul><li>Zero API keys</li><li>Instant settlement</li></ul>
  </main>
  <footer>Copyright 2026</footer>
</body>
</html>`;

    const mockFetch = async () => makeMockResp(sampleHtml, 200, { 'content-type': 'text/html; charset=utf-8' });
    const res = await runWebpageMarkdown(
        { url: 'https://docs.example.com/x402' },
        {
            fetchImpl: mockFetch,
            dnsLookupImpl: async () => [{ address: '93.184.216.34' }],
            nowImpl: () => FIXED_NOW_MS,
        }
    );

    assert.equal(res.httpStatus, 200);
    assert.equal(res.title, 'x402 Protocol Specification');
    assert.equal(res.metadata.canonicalUrl, 'https://docs.example.com/x402');
    assert.equal(res.metadata.openGraph.title, 'x402 Protocol OG Title');
    assert.equal(res.metadata.twitter.card, 'summary_large_image');
    assert.equal(res.jsonLd.length, 1);
    assert.equal(res.jsonLd[0]['@type'], 'TechArticle');
    assert.ok(res.contentMarkdown.includes('# HTTP 402 Micropayments'));
    assert.ok(res.contentMarkdown.includes('**$0.02 USDC**'));
    assert.ok(!res.contentMarkdown.includes('window.evil'));
    assert.ok(res.stats.estimatedTokens > 10);
    assert.equal(res.links.some((l) => l.type === 'internal' && l.url === 'https://docs.example.com/base'), true);
    assert.equal(res.links.some((l) => l.type === 'external' && l.url === 'https://external.org/spec'), true);
});

// =========================================================================
// End-to-End 10-Endpoint x402 Gateway + MCP tools/call Integration Test
// =========================================================================

test('x402 Gateway wires all 7 new endpoints on REST POST/GET and MCP tools/call with <= $0.10 USDC pricing', async () => {
    const mockUpstream = async (url) => {
        if (url.includes('dns.google')) return makeMockResp({ Status: 0, AD: true, Answer: [] });
        if (url.includes('registry.npmjs.org/demo/latest')) return makeMockResp({ version: '1.0.0', license: 'MIT' });
        if (url.includes('registry.npmjs.org/demo')) return makeMockResp({ 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': {} } });
        if (url.includes('api.osv.dev')) return makeMockResp({ vulns: [] });
        if (url.includes('api.gleif.org')) {
            return makeMockResp({
                data: [{ id: 'HWUPKR0MPOU8FGXBT394', attributes: { entity: { legalName: { name: 'Demo Corp' }, status: 'ACTIVE' }, registration: { status: 'ISSUED' } } }],
            });
        }
        if (url.includes('company_tickers.json')) return makeMockResp({});
        if (url.includes('api.llama.fi/protocol/aave')) return makeMockResp({ name: 'AAVE', tvl: [{ date: 1796000000, totalLiquidityUSD: 5_000_000_000 }], currentChainTvls: { Ethereum: 5_000_000_000 } });
        if (url.includes('yields.llama.fi/pools')) return makeMockResp({ data: [] });
        if (url.includes('api.openalex.org/works')) return makeMockResp({ results: [] });
        if (url.includes('export.arxiv.org')) return makeMockResp('<feed></feed>', 200, { 'content-type': 'application/atom+xml' });
        if (url.includes('avg_interest_rates')) return makeMockResp({ data: [{ record_date: '2026-11-30', security_desc: 'Total Interest-bearing Debt', avg_interest_rate_amt: '3.5' }] });
        if (url.includes('debt_to_penny')) return makeMockResp({ data: [{ record_date: '2026-12-04', tot_pub_debt_out_amt: '36000000000000' }] });
        if (url.includes('api.worldbank.org')) return makeMockResp([{ page: 1 }, []]);
        if (url.includes('public.example.org')) return makeMockResp('<html><head><title>Public</title></head><body><h1>Hello</h1></body></html>', 200, { 'content-type': 'text/html' });
        return makeMockResp({}, 404);
    };

    const { server, config } = createX402GatewayServer({
        configOptions: {
            payToAddress: TEST_WALLET,
            network: 'eip155:8453',
            testBypassToken: TEST_TOKEN,
            facilitatorUrl: 'https://facilitator.mock.local',
        },
        fetchImpl: mockUpstream,
        dnsLookupImpl: async () => [{ address: '93.184.216.34' }],
        nowImpl: () => FIXED_NOW_MS,
    });

    assert.equal(config.endpoints.length, 10);
    for (const ep of config.endpoints) {
        assert.ok(Number(ep.priceUsd) <= 0.10, `Endpoint ${ep.path} price $${ep.priceUsd} exceeds $0.10 cap`);
    }

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        const cases = [
            { path: '/api/dns-email-security', tool: 'dns_email_security_mcp', body: { domain: 'example.com' }, price: '0.02' },
            { path: '/api/pkg-supply-chain', tool: 'pkg_supply_chain_mcp', body: { ecosystem: 'npm', name: 'demo' }, price: '0.03' },
            { path: '/api/entity-compliance', tool: 'entity_compliance_mcp', body: { query: 'Demo Corp', includeRelationships: false }, price: '0.05' },
            { path: '/api/defi-protocol-risk', tool: 'defi_protocol_risk_mcp', body: { protocol: 'aave' }, price: '0.04' },
            { path: '/api/arxiv-openalex-intel', tool: 'arxiv_openalex_intel_mcp', body: { query: 'x402' }, price: '0.04' },
            { path: '/api/us-macro-treasury', tool: 'us_macro_treasury_mcp', body: { country: 'USA' }, price: '0.03' },
            { path: '/api/webpage-markdown', tool: 'webpage_markdown_mcp', body: { url: 'https://public.example.org' }, price: '0.02' },
        ];

        for (const c of cases) {
            // Paid REST POST
            const restRes = await fetch(`${baseUrl}${c.path}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'PAYMENT-SIGNATURE': `test:${TEST_TOKEN}`,
                },
                body: JSON.stringify(c.body),
            });
            assert.equal(restRes.status, 200, `Expected HTTP 200 for paid POST ${c.path}`);
            const restJson = await restRes.json();
            assert.equal(restJson.x402Billing.settled, true);
            assert.equal(restJson.x402Billing.priceUsd, c.price);
            assert.equal(typeof restJson.markdown, 'string');

            // Paid MCP tools/call
            const mcpRes = await fetch(`${baseUrl}/mcp`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'PAYMENT-SIGNATURE': `test:${TEST_TOKEN}`,
                },
                body: JSON.stringify({
                    jsonrpc: '2.0',
                    id: c.tool,
                    method: 'tools/call',
                    params: { name: c.tool, arguments: c.body },
                }),
            });
            assert.equal(mcpRes.status, 200, `Expected HTTP 200 for paid MCP ${c.tool}`);
            const mcpJson = await mcpRes.json();
            assert.equal(mcpJson.result.x402Billing.priceUsd, c.price);
            assert.equal(mcpJson.result.content[0].type, 'text');
        }

        // SSRF over paid REST returns clean HTTP 400 with SSRF blocked error
        const ssrfRes = await fetch(`${baseUrl}/api/webpage-markdown`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'PAYMENT-SIGNATURE': `test:${TEST_TOKEN}`,
            },
            body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
        });
        assert.equal(ssrfRes.status, 400);
        const ssrfJson = await ssrfRes.json();
        assert.match(ssrfJson.error, /SSRF blocked/i);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

// =========================================================================
// x402scan.com Discovery & OpenAPI 3.1.0 Compatibility Tests
// =========================================================================

test('GET /openapi.json serves valid OpenAPI 3.1.0 with all 10 paid POST /api/* schemas and free routes marked security: []', async () => {
    const { server, config } = createX402GatewayServer({
        configOptions: {
            payToAddress: TEST_WALLET,
            network: 'eip155:8453',
            facilitatorUrl: 'https://facilitator.payai.network',
        },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        const res = await fetch(`${baseUrl}/openapi.json`);
        assert.equal(res.status, 200);
        const spec = await res.json();

        assert.equal(spec.openapi, '3.1.0');
        assert.equal(spec.servers[0].url, baseUrl);
        assert.ok(spec.components?.securitySchemes?.x402PaymentSignature);
        assert.ok(spec.components?.securitySchemes?.x402LegacyPayment);

        // Explicitly verify all 5 free routes have security: []
        const freeRoutes = [
            ['/health', 'get'],
            ['/openapi.json', 'get'],
            ['/.well-known/x402', 'get'],
            ['/.well-known/x402.json', 'get'],
            ['/mcp', 'post'],
        ];
        for (const [routePath, method] of freeRoutes) {
            const op = spec.paths?.[routePath]?.[method];
            assert.ok(op, `OpenAPI spec must declare ${method.toUpperCase()} ${routePath}`);
            assert.deepEqual(op.security, [], `Free route ${routePath} must explicitly set security: []`);
        }

        // Verify all 10 paid POST /api/* routes have full JSON requestBody schemas & examples
        for (const ep of config.endpoints) {
            const op = spec.paths?.[ep.path]?.post;
            assert.ok(op, `OpenAPI spec must declare POST ${ep.path}`);
            assert.equal(op.operationId, ep.mcpToolName);
            assert.ok(Array.isArray(op.security) && op.security.length >= 1, `Paid route ${ep.path} must declare security`);
            const reqContent = op.requestBody?.content?.['application/json'];
            assert.ok(reqContent?.schema?.properties, `${ep.path} must include full JSON requestBody schema`);
            assert.ok(reqContent?.example && typeof reqContent.example === 'object', `${ep.path} must include JSON example`);
            assert.ok(op.responses?.['402'], `${ep.path} must document HTTP 402 response`);
            assert.equal(op['x-x402']?.priceUsd, ep.priceUsd);
            assert.equal(op['x-x402']?.payTo, TEST_WALLET);
        }
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('GET /.well-known/x402 returns x402scan { version: 1, resources } while keeping /.well-known/x402.json backward compatible', async () => {
    const handler = createVercelHandler({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_NETWORK: 'eip155:8453',
                X402_FACILITATOR_URL: 'https://facilitator.payai.network',
            },
        },
    });

    const invoke = async (url) => {
        let statusCode = 200;
        let raw = '';
        const res = {
            writeHead(code) {
                statusCode = code;
            },
            end(chunk) {
                raw += chunk ? String(chunk) : '';
            },
        };
        await handler(
            {
                method: 'GET',
                url,
                headers: { 'x-forwarded-host': 'x402-gateway.vercel.app' },
                readableEnded: true,
            },
            res
        );
        return { status: statusCode, json: JSON.parse(raw) };
    };

    const scanRes = await invoke('/.well-known/x402');
    assert.equal(scanRes.status, 200);
    assert.equal(scanRes.json.version, 1);
    assert.equal(Array.isArray(scanRes.json.resources), true);
    assert.equal(scanRes.json.resources.length, 10);
    assert.ok(scanRes.json.resources.includes('https://x402-gateway.vercel.app/api/sec-edgar'));
    assert.ok(scanRes.json.resources.includes('https://x402-gateway.vercel.app/api/webpage-markdown'));

    // Backward-compatible /.well-known/x402.json
    const fullRes = await invoke('/.well-known/x402.json');
    assert.equal(fullRes.status, 200);
    assert.equal(fullRes.json.x402Version, 2);
    assert.equal(fullRes.json.endpoints.length, 10);
    assert.equal(fullRes.json.service.openapiEndpoint, 'https://x402-gateway.vercel.app/openapi.json');
    assert.equal(fullRes.json.service.x402ScanDiscoveryEndpoint, 'https://x402-gateway.vercel.app/.well-known/x402');
});

test('All 10 paid /api/* routes return HTTP 402 BEFORE body validation for empty POST {} and unpaid GET crawler probes', async () => {
    const { server, config } = createX402GatewayServer({
        configOptions: {
            payToAddress: TEST_WALLET,
            network: 'eip155:8453',
            facilitatorUrl: 'https://facilitator.payai.network',
        },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        for (const ep of config.endpoints) {
            // 1. Empty POST {} (missing required input fields) MUST return 402, NOT 400
            const emptyPostRes = await fetch(`${baseUrl}${ep.path}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
            });
            assert.equal(emptyPostRes.status, 402, `POST ${ep.path} with {} must return HTTP 402 before validation`);
            const postHeader = decodeBase64Json(emptyPostRes.headers.get('payment-required'));
            const postBody = await emptyPostRes.json();
            assert.equal(postBody.accepts[0].amount, ep.amountAtomic);
            assert.equal(postBody.accepts[0].maxAmountRequired, undefined);
            assert.equal(postBody.accepts[0].payTo, TEST_WALLET);
            assert.equal(postHeader.accepts[0].amount, ep.amountAtomic);
            assert.ok(
                postBody.extensions?.bazaar?.info?.input?.body
                && Object.keys(postBody.extensions.bazaar.info.input.body).length > 0,
                `POST ${ep.path} 402 must expose non-empty extensions.bazaar.info.input.body`
            );

            // 2. Unpaid GET crawler probe (including GET /api/sec-edgar) MUST return identical HTTP 402 challenge
            const getRes = await fetch(`${baseUrl}${ep.path}`, { method: 'GET' });
            assert.equal(getRes.status, 402, `GET ${ep.path} without payment must return HTTP 402`);
            const getHeader = decodeBase64Json(getRes.headers.get('payment-required'));
            const getBody = await getRes.json();
            assert.equal(getBody.x402Version, 2);
            assert.equal(getBody.accepts[0].network, 'eip155:8453');
            assert.equal(getBody.accepts[0].amount, ep.amountAtomic);
            assert.equal(getBody.accepts[0].maxAmountRequired, undefined);
            assert.equal(getBody.accepts[0].payTo, TEST_WALLET);
            assert.deepEqual(getHeader.accepts[0].amount, ep.amountAtomic);
            assert.ok(getHeader.extensions?.bazaar?.info?.input?.body);
        }

        // 3. Even invalid/empty-string POST without payment returns 402 (never 400)
        const rawEmptyPost = await fetch(`${baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '',
        });
        assert.equal(rawEmptyPost.status, 402);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});
