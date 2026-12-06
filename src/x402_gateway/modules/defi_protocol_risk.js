import {
    clampInt,
    clampNumber,
    fetchJsonSafe,
    formatIsoNow,
    formatUsdCompact,
    normalizeOutputFormat,
    sanitizeText,
} from './http_utils.js';

export const DEFI_PROTOCOL_RISK_SCHEMA = {
    name: 'defi_protocol_risk_mcp',
    title: 'DeFi Protocol TVL, Chain Concentration & Yield Risk Intelligence',
    description: 'Analyze DeFi protocol TVL 7d/30d momentum, multi-chain concentration (HHI & dominance), audit posture, and top yield pool APY/IL risk via DefiLlama public APIs (api.llama.fi + yields.llama.fi) in structured JSON and LLM-ready Markdown.',
    priceUsd: '0.04',
    category: 'defi',
    tags: ['defi', 'defillama', 'tvl', 'yield', 'protocol-risk', 'onchain', 'base', 'ethereum', 'mcp'],
    exampleInput: {
        protocol: 'aave',
        includeYieldPools: true,
        maxPools: 8,
        minPoolTvlUsd: 1000000,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
            protocol: {
                type: 'string',
                description: 'DefiLlama protocol slug (e.g. "aave", "uniswap", "lido", "aerodrome", "compound-v3").',
            },
            protocols: {
                type: 'array',
                description: 'List of DefiLlama protocol slugs to analyze (1-3).',
                items: { type: 'string' },
                minItems: 1,
                maxItems: 3,
            },
            includeYieldPools: {
                type: 'boolean',
                description: 'Fetch top yield pools from yields.llama.fi/pools matching this protocol.',
                default: true,
            },
            maxPools: {
                type: 'integer',
                description: 'Maximum top yield pools returned per protocol (1-25).',
                minimum: 1,
                maximum: 25,
                default: 10,
            },
            minPoolTvlUsd: {
                type: 'number',
                description: 'Minimum pool TVL in USD to include in yield table.',
                minimum: 0,
                default: 100000,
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
        required: ['generatedAt', 'protocols', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            protocols: { type: 'array', items: { type: 'object' } },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    protocolsRequested: { type: 'integer' },
                    protocolsAnalyzed: { type: 'integer' },
                    totalTvlUsd: { type: 'number' },
                    avgRiskScore: { type: 'number' },
                    totalPoolsReturned: { type: 'integer' },
                },
            },
        },
    },
};

const NON_CHAIN_TVL_KEYS = new Set([
    'borrowed',
    'staking',
    'pool2',
    'vesting',
    'treasury',
    'offers',
    'doublecounted',
    'liquidstaking',
    'dcAndLsOverlap',
]);

// Module-level short TTL cache for yields.llama.fi/pools when using real global fetch
let cachedYieldPools = null;
let cachedYieldPoolsAt = 0;

export function normalizeProtocolSlug(raw) {
    const slug = String(raw || '').trim().toLowerCase()
        .replace(/\s+/g, '-')
        .replace(/[^a-z0-9-]/g, '');
    if (!slug || slug.length > 80) {
        throw new Error(`Invalid DeFi protocol slug "${raw}"`);
    }
    return slug;
}

export function computeTvlChanges(tvlSeries = []) {
    const valid = (Array.isArray(tvlSeries) ? tvlSeries : [])
        .filter((p) => p && Number.isFinite(Number(p.date)) && Number.isFinite(Number(p.totalLiquidityUSD)))
        .map((p) => ({ date: Number(p.date), tvl: Number(p.totalLiquidityUSD) }))
        .sort((a, b) => a.date - b.date);

    if (valid.length === 0) {
        return {
            currentTvlUsd: 0,
            tvl7dAgoUsd: null,
            tvl30dAgoUsd: null,
            change7dPct: null,
            change30dPct: null,
            latestPointDate: null,
        };
    }

    const latest = valid[valid.length - 1];
    const findClosestBefore = (targetTs) => {
        let best = null;
        for (let i = valid.length - 1; i >= 0; i -= 1) {
            if (valid[i].date <= targetTs) {
                best = valid[i];
                break;
            }
        }
        return best;
    };

    const p7 = findClosestBefore(latest.date - 7 * 86400);
    const p30 = findClosestBefore(latest.date - 30 * 86400);

    const pct = (curr, prev) => {
        if (!prev || prev.tvl <= 0) return null;
        return Number((((curr - prev.tvl) / prev.tvl) * 100).toFixed(2));
    };

    return {
        currentTvlUsd: Number(latest.tvl.toFixed(2)),
        tvl7dAgoUsd: p7 ? Number(p7.tvl.toFixed(2)) : null,
        tvl30dAgoUsd: p30 ? Number(p30.tvl.toFixed(2)) : null,
        change7dPct: pct(latest.tvl, p7),
        change30dPct: pct(latest.tvl, p30),
        latestPointDate: new Date(latest.date * 1000).toISOString(),
    };
}

export function computeChainConcentration(currentChainTvls = {}) {
    const entries = [];
    let borrowedUsd = 0;
    let stakingUsd = 0;

    for (const [key, rawVal] of Object.entries(currentChainTvls || {})) {
        const val = Number(rawVal);
        if (!Number.isFinite(val) || val <= 0) continue;
        const lower = key.toLowerCase();
        if (lower === 'borrowed') {
            borrowedUsd = val;
            continue;
        }
        if (lower === 'staking') {
            stakingUsd = val;
            continue;
        }
        if (NON_CHAIN_TVL_KEYS.has(lower) || /-(borrowed|staking|pool2|vesting|treasury|offers)$/i.test(key)) {
            continue;
        }
        entries.push({ chain: key, tvlUsd: Number(val.toFixed(2)) });
    }

    entries.sort((a, b) => b.tvlUsd - a.tvlUsd);
    const total = entries.reduce((sum, e) => sum + e.tvlUsd, 0);

    const breakdown = entries.map((e) => ({
        chain: e.chain,
        tvlUsd: e.tvlUsd,
        sharePct: total > 0 ? Number(((e.tvlUsd / total) * 100).toFixed(2)) : 0,
    }));

    // Herfindahl-Hirschman Index (0..10000)
    const hhi = Math.round(breakdown.reduce((sum, c) => sum + (c.sharePct * c.sharePct), 0));
    const topChain = breakdown[0] || null;
    let concentrationLevel = 'DIVERSIFIED';
    if (breakdown.length <= 1 || (topChain && topChain.sharePct >= 95)) concentrationLevel = 'SINGLE_CHAIN';
    else if (hhi >= 5000 || (topChain && topChain.sharePct >= 70)) concentrationLevel = 'HIGH';
    else if (hhi >= 2500) concentrationLevel = 'MODERATE';

    return {
        chainCount: breakdown.length,
        totalChainTvlUsd: Number(total.toFixed(2)),
        topChain: topChain?.chain || null,
        topChainSharePct: topChain?.sharePct ?? 0,
        hhi,
        concentrationLevel,
        borrowedUsd: Number(borrowedUsd.toFixed(2)),
        stakingUsd: Number(stakingUsd.toFixed(2)),
        breakdown: breakdown.slice(0, 12),
    };
}

async function fetchYieldPoolsCatalog(fetchImpl) {
    const isDefaultFetch = fetchImpl === fetch;
    const now = Date.now();
    if (isDefaultFetch && cachedYieldPools && now - cachedYieldPoolsAt < 300_000) {
        return { ok: true, pools: cachedYieldPools, cached: true };
    }

    const res = await fetchJsonSafe('https://yields.llama.fi/pools', {}, { fetchImpl, timeoutMs: 8500 });
    if (!res.ok || !Array.isArray(res.data?.data)) {
        return { ok: false, pools: [], error: res.error || 'DefiLlama yields API unavailable' };
    }

    if (isDefaultFetch) {
        cachedYieldPools = res.data.data;
        cachedYieldPoolsAt = now;
    }

    return { ok: true, pools: res.data.data, cached: false };
}

function matchProtocolPools(allPools, slug, { maxPools, minPoolTvlUsd }) {
    const rootToken = slug.split('-')[0];
    const matched = allPools.filter((p) => {
        const proj = String(p?.project || '').toLowerCase();
        if (!proj) return false;
        const tvl = Number(p?.tvlUsd || 0);
        if (!Number.isFinite(tvl) || tvl < minPoolTvlUsd) return false;
        return proj === slug
            || proj.startsWith(`${slug}-`)
            || (rootToken.length >= 4 && (proj === rootToken || proj.startsWith(`${rootToken}-`)));
    });

    matched.sort((a, b) => Number(b.tvlUsd || 0) - Number(a.tvlUsd || 0));

    return matched.slice(0, maxPools).map((p) => ({
        poolId: p.pool || null,
        project: p.project || slug,
        chain: p.chain || 'Unknown',
        symbol: p.symbol || 'Unknown',
        tvlUsd: Number(Number(p.tvlUsd || 0).toFixed(2)),
        apy: p.apy !== null && p.apy !== undefined ? Number(Number(p.apy).toFixed(2)) : null,
        apyBase: p.apyBase !== null && p.apyBase !== undefined ? Number(Number(p.apyBase).toFixed(2)) : null,
        apyReward: p.apyReward !== null && p.apyReward !== undefined ? Number(Number(p.apyReward).toFixed(2)) : null,
        stablecoin: Boolean(p.stablecoin),
        ilRisk: p.ilRisk || 'unknown',
        exposure: p.exposure || 'unknown',
    }));
}

export function computeDefiRiskScore({ tvlMetrics, concentration, auditsCount, topPools }) {
    let risk = 10;
    const findings = [];

    if (tvlMetrics.currentTvlUsd < 10_000_000) {
        risk += 20;
        findings.push({ severity: 'MEDIUM', category: 'LIQUIDITY', message: `Low protocol TVL (${formatUsdCompact(tvlMetrics.currentTvlUsd)} < $10M) increases liquidity and rug/exploit sensitivity.` });
    } else if (tvlMetrics.currentTvlUsd < 100_000_000) {
        risk += 8;
    }

    if (tvlMetrics.change7dPct !== null && tvlMetrics.change7dPct <= -20) {
        risk += 25;
        findings.push({ severity: 'HIGH', category: 'TVL_OUTFLOW', message: `Sharp 7-day TVL drawdown of ${tvlMetrics.change7dPct}% indicates acute liquidity flight.` });
    } else if (tvlMetrics.change7dPct !== null && tvlMetrics.change7dPct <= -10) {
        risk += 12;
        findings.push({ severity: 'MEDIUM', category: 'TVL_OUTFLOW', message: `Notable 7-day TVL outflow of ${tvlMetrics.change7dPct}%.` });
    }

    if (tvlMetrics.change30dPct !== null && tvlMetrics.change30dPct <= -30) {
        risk += 18;
        findings.push({ severity: 'HIGH', category: 'TVL_TREND', message: `Sustained 30-day TVL contraction of ${tvlMetrics.change30dPct}%.` });
    }

    if (concentration.concentrationLevel === 'SINGLE_CHAIN') {
        risk += 18;
        findings.push({ severity: 'MEDIUM', category: 'CONCENTRATION', message: `Single-chain dependency: ${concentration.topChainSharePct}% of TVL sits on ${concentration.topChain || 'one chain'} (HHI ${concentration.hhi}).` });
    } else if (concentration.concentrationLevel === 'HIGH') {
        risk += 10;
        findings.push({ severity: 'LOW', category: 'CONCENTRATION', message: `High chain concentration: ${concentration.topChain} represents ${concentration.topChainSharePct}% of TVL (HHI ${concentration.hhi}).` });
    }

    if (auditsCount === 0) {
        risk += 15;
        findings.push({ severity: 'MEDIUM', category: 'AUDIT', message: 'No public smart-contract audits listed in DefiLlama metadata.' });
    }

    const highRewardPool = topPools.find((p) => (p.apyReward || 0) > 25 && (p.apyReward || 0) > (p.apyBase || 0) * 3);
    if (highRewardPool) {
        risk += 8;
        findings.push({ severity: 'INFO', category: 'YIELD_SUSTAINABILITY', message: `Pool ${highRewardPool.symbol} (${highRewardPool.chain}) relies heavily on token emissions (${highRewardPool.apyReward}% reward APY vs ${highRewardPool.apyBase ?? 0}% base).` });
    }

    const riskScore = Math.min(100, Math.max(0, Math.round(risk)));
    let riskLevel = 'LOW';
    if (riskScore >= 70) riskLevel = 'CRITICAL';
    else if (riskScore >= 45) riskLevel = 'HIGH';
    else if (riskScore >= 25) riskLevel = 'MEDIUM';

    return { riskScore, riskLevel, findings };
}

function buildProtocolAnalysis(slug, res, { allPools, yieldsStatus, maxPools, minPoolTvlUsd }) {
    if (!res.ok || !res.data || !res.data.name) {
        return {
            slug,
            found: false,
            error: res.error || `Protocol "${slug}" not found on DefiLlama`,
            tvl: computeTvlChanges([]),
            chainConcentration: computeChainConcentration({}),
            topPools: [],
            riskScore: 75,
            riskLevel: 'HIGH',
            findings: [{ severity: 'HIGH', category: 'AVAILABILITY', message: res.error || 'Protocol lookup failed.' }],
        };
    }

    const d = res.data;
    const tvlMetrics = computeTvlChanges(d.tvl);
    const concentration = computeChainConcentration(d.currentChainTvls);
    // Fallback if tvl array was empty but currentChainTvls has values
    if (tvlMetrics.currentTvlUsd === 0 && concentration.totalChainTvlUsd > 0) {
        tvlMetrics.currentTvlUsd = concentration.totalChainTvlUsd;
    }

    const auditLinks = Array.isArray(d.audit_links) ? d.audit_links.filter(Boolean) : [];
    const auditsNum = Number.parseInt(String(d.audits ?? ''), 10);
    const auditsCount = Number.isFinite(auditsNum) ? Math.max(auditsNum, auditLinks.length) : auditLinks.length;

    const topPools = yieldsStatus === 'ok'
        ? matchProtocolPools(allPools, slug, { maxPools, minPoolTvlUsd })
        : [];

    const { riskScore, riskLevel, findings } = computeDefiRiskScore({
        tvlMetrics,
        concentration,
        auditsCount,
        topPools,
    });

    return {
        slug,
        found: true,
        name: d.name,
        symbol: d.symbol || null,
        category: d.category || null,
        url: d.url || null,
        description: sanitizeText(d.description || '', 240),
        mcapUsd: Number.isFinite(Number(d.mcap)) ? Number(d.mcap) : null,
        auditsCount,
        auditLinks: auditLinks.slice(0, 5),
        tvl: tvlMetrics,
        chainConcentration: concentration,
        yieldsStatus,
        topPools,
        riskScore,
        riskLevel,
        findings,
    };
}

function buildMarkdownBrief(result) {
    const lines = [
        '# DeFi Protocol TVL, Chain Concentration & Yield Risk Intelligence',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Protocols Analyzed**: ${result.summary.protocolsAnalyzed}/${result.summary.protocolsRequested}`,
        `- **Combined TVL**: ${formatUsdCompact(result.summary.totalTvlUsd)}`,
        `- **Average Risk Score**: ${result.summary.avgRiskScore}/100`,
        '',
        '## Protocol Overview',
        '',
        '| Protocol | Category | Current TVL | 7d Change | 30d Change | Top Chain Share | Risk |',
        '| --- | --- | --- | --- | --- | --- | --- |',
    ];

    for (const p of result.protocols) {
        const c7 = p.tvl.change7dPct !== null ? `${p.tvl.change7dPct >= 0 ? '+' : ''}${p.tvl.change7dPct}%` : 'n/a';
        const c30 = p.tvl.change30dPct !== null ? `${p.tvl.change30dPct >= 0 ? '+' : ''}${p.tvl.change30dPct}%` : 'n/a';
        const topChain = p.chainConcentration.topChain
            ? `${p.chainConcentration.topChain} (${p.chainConcentration.topChainSharePct}%)`
            : 'n/a';
        lines.push(`| **${p.name || p.slug}** | ${p.category || 'n/a'} | ${formatUsdCompact(p.tvl.currentTvlUsd)} | ${c7} | ${c30} | ${topChain} | **${p.riskLevel}** (${p.riskScore}) |`);
    }

    for (const p of result.protocols) {
        lines.push('', `### ${p.name || p.slug} (\`${p.slug}\`)`);
        if (p.chainConcentration.breakdown.length > 0) {
            const topChainsStr = p.chainConcentration.breakdown.slice(0, 5)
                .map((c) => `${c.chain}: ${formatUsdCompact(c.tvlUsd)} (${c.sharePct}%)`)
                .join(' · ');
            lines.push(`- **Chain Breakdown (HHI ${p.chainConcentration.hhi}, ${p.chainConcentration.concentrationLevel})**: ${topChainsStr}`);
        }
        if (p.topPools.length > 0) {
            lines.push('', '| Pool | Chain | TVL | Total APY | Base / Reward | IL Risk |', '| --- | --- | --- | --- | --- | --- |');
            for (const pool of p.topPools.slice(0, 8)) {
                const apyStr = pool.apy !== null ? `${pool.apy}%` : 'n/a';
                const splitStr = `${pool.apyBase ?? 0}% / ${pool.apyReward ?? 0}%`;
                lines.push(`| ${pool.symbol} | ${pool.chain} | ${formatUsdCompact(pool.tvlUsd)} | ${apyStr} | ${splitStr} | ${pool.ilRisk} |`);
            }
        }
        if (p.findings.length > 0) {
            lines.push('');
            for (const f of p.findings) {
                lines.push(`- **[${f.severity}] ${f.category}**: ${f.message}`);
            }
        }
    }

    return lines.join('\n');
}

export async function runDefiProtocolRisk(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    const rawList = Array.isArray(rawInput.protocols) && rawInput.protocols.length > 0
        ? rawInput.protocols.slice(0, 3)
        : (rawInput.protocol ? [rawInput.protocol] : []);

    if (rawList.length === 0) {
        throw new Error('Input requires "protocol" (DefiLlama slug string, e.g. "aave") or "protocols" array.');
    }

    const slugs = [...new Set(rawList.map(normalizeProtocolSlug))];
    const includeYieldPools = rawInput.includeYieldPools !== false;
    const maxPools = clampInt(rawInput.maxPools, 1, 25, 10);
    const minPoolTvlUsd = clampNumber(rawInput.minPoolTvlUsd, 0, 1e12, 100000);
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');

    // Fetch protocol payloads and yields catalog in parallel to keep latency well under Vercel 30s limit
    const [yieldsRes, rawProtocolResponses] = await Promise.all([
        includeYieldPools
            ? fetchYieldPoolsCatalog(fetchImpl)
            : Promise.resolve({ ok: false, pools: [], error: null }),
        Promise.all(
            slugs.map(async (slug) => ({
                slug,
                res: await fetchJsonSafe(`https://api.llama.fi/protocol/${encodeURIComponent(slug)}`, {}, { fetchImpl, timeoutMs: 9500 }),
            }))
        ),
    ]);

    const yieldsStatus = !includeYieldPools ? 'skipped' : (yieldsRes.ok ? 'ok' : 'unavailable');

    const protocols = rawProtocolResponses.map(({ slug, res }) => buildProtocolAnalysis(slug, res, {
        allPools: yieldsRes.pools,
        yieldsStatus,
        maxPools,
        minPoolTvlUsd,
    }));

    const analyzed = protocols.filter((p) => p.found);
    const totalTvlUsd = Number(analyzed.reduce((sum, p) => sum + (p.tvl.currentTvlUsd || 0), 0).toFixed(2));
    const avgRiskScore = protocols.length > 0
        ? Number((protocols.reduce((sum, p) => sum + p.riskScore, 0) / protocols.length).toFixed(1))
        : 0;
    const totalPoolsReturned = protocols.reduce((sum, p) => sum + p.topPools.length, 0);

    const summary = {
        protocolsRequested: slugs.length,
        protocolsAnalyzed: analyzed.length,
        totalTvlUsd,
        avgRiskScore,
        totalPoolsReturned,
        yieldsStatus,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        protocols,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
