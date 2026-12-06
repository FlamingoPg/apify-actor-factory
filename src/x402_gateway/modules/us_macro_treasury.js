import {
    fetchJsonSafe,
    formatIsoNow,
    formatUsdCompact,
    normalizeOutputFormat,
} from './http_utils.js';

export const US_MACRO_TREASURY_SCHEMA = {
    name: 'us_macro_treasury_mcp',
    title: 'US Treasury Yield/Debt & World Bank Macro Intelligence',
    description: 'Retrieve official US Treasury average interest rates across Bills/Notes/Bonds/TIPS, daily Debt-to-the-Penny trends (api.fiscaldata.treasury.gov), and World Bank macro indicators (GDP growth, CPI inflation, unemployment, nominal GDP) in structured JSON and LLM-ready Markdown.',
    priceUsd: '0.03',
    category: 'finance',
    tags: ['macro', 'treasury', 'yields', 'us-debt', 'world-bank', 'gdp', 'inflation', 'finance', 'mcp'],
    exampleInput: {
        country: 'USA',
        includeTreasuryRates: true,
        includeDebtTrend: true,
        includeWorldBank: true,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
            country: {
                type: 'string',
                description: 'ISO-3 country code for World Bank macro indicators (default "USA", e.g. "USA", "GBR", "DEU", "JPN", "CHN").',
                default: 'USA',
            },
            includeTreasuryRates: {
                type: 'boolean',
                description: 'Fetch latest US Treasury average interest rates by security type.',
                default: true,
            },
            includeDebtTrend: {
                type: 'boolean',
                description: 'Fetch US Treasury Debt to the Penny recent trend.',
                default: true,
            },
            includeWorldBank: {
                type: 'boolean',
                description: 'Fetch World Bank macro indicators for the selected country.',
                default: true,
            },
            indicators: {
                type: 'array',
                description: 'Optional World Bank indicator codes (up to 6). Defaults to GDP growth, CPI inflation, unemployment, and nominal GDP.',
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
        required: ['generatedAt', 'country', 'treasuryRates', 'debtTrend', 'worldBankIndicators', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            country: { type: 'string' },
            treasuryRates: { type: ['object', 'null'] },
            debtTrend: { type: ['object', 'null'] },
            worldBankIndicators: { type: 'array', items: { type: 'object' } },
            sourceStatus: { type: 'object' },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    treasuryLatestDate: { type: ['string', 'null'] },
                    totalInterestBearingRatePct: { type: ['number', 'null'] },
                    totalPublicDebtUsd: { type: ['number', 'null'] },
                    debtLatestDate: { type: ['string', 'null'] },
                    worldBankIndicatorsReturned: { type: 'integer' },
                },
            },
        },
    },
};

export const DEFAULT_WORLD_BANK_INDICATORS = [
    { code: 'NY.GDP.MKTP.KD.ZG', label: 'GDP Growth (Annual %)', unit: '%' },
    { code: 'FP.CPI.TOTL.ZG', label: 'CPI Inflation (Annual %)', unit: '%' },
    { code: 'SL.UEM.TOTL.ZS', label: 'Unemployment (% of Labor Force)', unit: '%' },
    { code: 'NY.GDP.MKTP.CD', label: 'Nominal GDP (Current US$)', unit: 'USD' },
];

export function normalizeCountryCode(raw = 'USA') {
    const code = String(raw || 'USA').trim().toUpperCase();
    if (!/^[A-Z]{2,3}$/.test(code)) {
        throw new Error(`Invalid country ISO code "${raw}". Use 2- or 3-letter ISO code like "USA", "GBR", "JPN".`);
    }
    return code;
}

export function parseTreasuryRates(rows = []) {
    if (!Array.isArray(rows) || rows.length === 0) {
        return {
            latestRecordDate: null,
            totalInterestBearingRatePct: null,
            securities: [],
        };
    }

    const latestDate = rows[0]?.record_date || null;
    const latestRows = latestDate ? rows.filter((r) => r.record_date === latestDate) : rows;

    const securities = latestRows
        .map((r) => ({
            securityType: r.security_type_desc || null,
            securityDesc: r.security_desc || 'Unknown',
            avgInterestRatePct: Number.isFinite(Number(r.avg_interest_rate_amt))
                ? Number(Number(r.avg_interest_rate_amt).toFixed(3))
                : null,
            recordDate: r.record_date || latestDate,
        }))
        .filter((s) => s.avgInterestRatePct !== null);

    const totalEntry = securities.find((s) => /total interest-bearing debt/i.test(s.securityDesc))
        || securities.find((s) => /total marketable/i.test(s.securityDesc))
        || null;

    return {
        latestRecordDate: latestDate,
        totalInterestBearingRatePct: totalEntry ? totalEntry.avgInterestRatePct : null,
        securities,
    };
}

export function parseDebtToPenny(rows = []) {
    if (!Array.isArray(rows) || rows.length === 0) {
        return {
            latestRecordDate: null,
            totalPublicDebtUsd: null,
            debtHeldByPublicUsd: null,
            intragovernmentalUsd: null,
            periodStartDate: null,
            periodChangeUsd: null,
            periodChangePct: null,
            observationsCount: 0,
            recentObservations: [],
        };
    }

    const parsed = rows
        .map((r) => ({
            recordDate: r.record_date || null,
            totalPublicDebtUsd: Number(r.tot_pub_debt_out_amt),
            debtHeldByPublicUsd: Number(r.debt_held_public_amt),
            intragovernmentalUsd: Number(r.intragov_hold_amt),
        }))
        .filter((r) => r.recordDate && Number.isFinite(r.totalPublicDebtUsd))
        .sort((a, b) => b.recordDate.localeCompare(a.recordDate));

    if (parsed.length === 0) {
        return {
            latestRecordDate: null,
            totalPublicDebtUsd: null,
            debtHeldByPublicUsd: null,
            intragovernmentalUsd: null,
            periodStartDate: null,
            periodChangeUsd: null,
            periodChangePct: null,
            observationsCount: 0,
            recentObservations: [],
        };
    }

    const latest = parsed[0];
    const oldest = parsed[parsed.length - 1];
    const periodChangeUsd = parsed.length > 1
        ? Number((latest.totalPublicDebtUsd - oldest.totalPublicDebtUsd).toFixed(2))
        : 0;
    const periodChangePct = parsed.length > 1 && oldest.totalPublicDebtUsd > 0
        ? Number(((periodChangeUsd / oldest.totalPublicDebtUsd) * 100).toFixed(4))
        : 0;

    return {
        latestRecordDate: latest.recordDate,
        totalPublicDebtUsd: Number(latest.totalPublicDebtUsd.toFixed(2)),
        debtHeldByPublicUsd: Number.isFinite(latest.debtHeldByPublicUsd) ? Number(latest.debtHeldByPublicUsd.toFixed(2)) : null,
        intragovernmentalUsd: Number.isFinite(latest.intragovernmentalUsd) ? Number(latest.intragovernmentalUsd.toFixed(2)) : null,
        periodStartDate: oldest.recordDate,
        periodChangeUsd,
        periodChangePct,
        observationsCount: parsed.length,
        recentObservations: parsed.slice(0, 7),
    };
}

export function parseWorldBankIndicatorResponse(payload, fallbackCode, fallbackMeta = null) {
    // World Bank v2 returns [metaObj, dataArray]
    if (!Array.isArray(payload) || !Array.isArray(payload[1])) {
        return {
            code: fallbackCode,
            name: fallbackMeta?.label || fallbackCode,
            unit: fallbackMeta?.unit || null,
            latestYear: null,
            latestValue: null,
            previousYear: null,
            previousValue: null,
            yoyDelta: null,
            series: [],
        };
    }

    const valid = payload[1]
        .filter((row) => row && row.value !== null && row.value !== undefined && Number.isFinite(Number(row.value)))
        .map((row) => ({
            year: String(row.date || ''),
            value: Number(Number(row.value).toFixed(4)),
            indicatorName: row.indicator?.value || null,
            countryName: row.country?.value || null,
        }))
        .sort((a, b) => b.year.localeCompare(a.year));

    const latest = valid[0] || null;
    const prev = valid[1] || null;
    const yoyDelta = latest && prev ? Number((latest.value - prev.value).toFixed(4)) : null;

    return {
        code: fallbackCode,
        name: latest?.indicatorName || fallbackMeta?.label || fallbackCode,
        countryName: latest?.countryName || null,
        unit: fallbackMeta?.unit || null,
        latestYear: latest?.year || null,
        latestValue: latest?.value ?? null,
        previousYear: prev?.year || null,
        previousValue: prev?.value ?? null,
        yoyDelta,
        series: valid.slice(0, 5).map(({ year, value }) => ({ year, value })),
    };
}

function formatWbValue(ind) {
    if (ind.latestValue === null) return 'N/A';
    if (ind.unit === 'USD' || ind.code === 'NY.GDP.MKTP.CD') return formatUsdCompact(ind.latestValue);
    if (ind.unit === '%' || /%/.test(ind.name)) return `${ind.latestValue.toFixed(2)}%`;
    return String(ind.latestValue);
}

function buildMarkdownBrief(result) {
    const lines = [
        `# US Treasury Yield/Debt & World Bank Macro Intelligence (${result.country})`,
        '',
        `- **Generated At**: ${result.generatedAt}`,
    ];

    if (result.treasuryRates?.latestRecordDate) {
        lines.push(`- **US Treasury Avg Interest Rate (Total Interest-Bearing Debt)**: ${result.treasuryRates.totalInterestBearingRatePct ?? 'n/a'}% (as of ${result.treasuryRates.latestRecordDate})`);
    }
    if (result.debtTrend?.totalPublicDebtUsd) {
        const chgSign = (result.debtTrend.periodChangeUsd || 0) >= 0 ? '+' : '';
        lines.push(`- **US Total Public Debt**: ${formatUsdCompact(result.debtTrend.totalPublicDebtUsd)} as of ${result.debtTrend.latestRecordDate} (${chgSign}${formatUsdCompact(result.debtTrend.periodChangeUsd)} / ${chgSign}${result.debtTrend.periodChangePct}% since ${result.debtTrend.periodStartDate})`);
    }

    if (result.treasuryRates?.securities?.length > 0) {
        lines.push(
            '',
            `## US Treasury Average Interest Rates (${result.treasuryRates.latestRecordDate})`,
            '',
            '| Security | Type | Avg Interest Rate (%) |',
            '| --- | --- | --- |'
        );
        for (const s of result.treasuryRates.securities.slice(0, 12)) {
            lines.push(`| ${s.securityDesc} | ${s.securityType || '-'} | ${s.avgInterestRatePct.toFixed(3)}% |`);
        }
    }

    if (result.debtTrend?.totalPublicDebtUsd) {
        lines.push(
            '',
            '## US Public Debt Composition (Debt to the Penny)',
            '',
            `- **Total Public Debt Outstanding**: ${formatUsdCompact(result.debtTrend.totalPublicDebtUsd)}`,
            `- **Debt Held by the Public**: ${formatUsdCompact(result.debtTrend.debtHeldByPublicUsd)}`,
            `- **Intragovernmental Holdings**: ${formatUsdCompact(result.debtTrend.intragovernmentalUsd)}`
        );
    }

    if (result.worldBankIndicators.length > 0) {
        lines.push(
            '',
            `## World Bank Macro Indicators (${result.country})`,
            '',
            '| Indicator | Code | Latest Year | Latest Value | YoY Change |',
            '| --- | --- | --- | --- | --- |'
        );
        for (const ind of result.worldBankIndicators) {
            const deltaStr = ind.yoyDelta === null
                ? 'n/a'
                : (ind.unit === 'USD' ? `${ind.yoyDelta >= 0 ? '+' : ''}${formatUsdCompact(ind.yoyDelta)}` : `${ind.yoyDelta >= 0 ? '+' : ''}${ind.yoyDelta.toFixed(2)}`);
            lines.push(`| ${ind.name} | \`${ind.code}\` | ${ind.latestYear || 'n/a'} | **${formatWbValue(ind)}** | ${deltaStr} |`);
        }
    }

    return lines.join('\n');
}

export async function runUsMacroTreasury(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    const country = normalizeCountryCode(rawInput.country || 'USA');
    const includeTreasuryRates = rawInput.includeTreasuryRates !== false;
    const includeDebtTrend = rawInput.includeDebtTrend !== false;
    const includeWorldBank = rawInput.includeWorldBank !== false;
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');

    const defaultByCode = new Map(DEFAULT_WORLD_BANK_INDICATORS.map((d) => [d.code, d]));
    const indicatorCodes = Array.isArray(rawInput.indicators) && rawInput.indicators.length > 0
        ? rawInput.indicators
            .slice(0, 6)
            .map((c) => String(c || '').trim().toUpperCase())
            .filter((c) => /^[A-Z0-9._-]+$/.test(c))
        : DEFAULT_WORLD_BANK_INDICATORS.map((d) => d.code);

    const ratesUrl = 'https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/avg_interest_rates?sort=-record_date&page[size]=30';
    const debtUrl = 'https://api.fiscaldata.treasury.gov/services/api/fiscal_service/v2/accounting/od/debt_to_penny?sort=-record_date&page[size]=30';

    const [ratesRes, debtRes, wbResults] = await Promise.all([
        includeTreasuryRates
            ? fetchJsonSafe(ratesUrl, {}, { fetchImpl, timeoutMs: 9000 })
            : Promise.resolve({ ok: false, skipped: true }),
        includeDebtTrend
            ? fetchJsonSafe(debtUrl, {}, { fetchImpl, timeoutMs: 9000 })
            : Promise.resolve({ ok: false, skipped: true }),
        includeWorldBank
            ? Promise.all(
                indicatorCodes.map(async (code) => {
                    const url = `https://api.worldbank.org/v2/country/${encodeURIComponent(country)}/indicator/${encodeURIComponent(code)}?format=json&per_page=10&mrv=5`;
                    const r = await fetchJsonSafe(url, {}, { fetchImpl, timeoutMs: 9000 });
                    return { code, res: r };
                })
            )
            : Promise.resolve([]),
    ]);

    const treasuryRates = includeTreasuryRates
        ? (ratesRes.ok ? parseTreasuryRates(ratesRes.data?.data || []) : { error: ratesRes.error, latestRecordDate: null, totalInterestBearingRatePct: null, securities: [] })
        : null;

    const debtTrend = includeDebtTrend
        ? (debtRes.ok ? parseDebtToPenny(debtRes.data?.data || []) : { error: debtRes.error, latestRecordDate: null, totalPublicDebtUsd: null, observationsCount: 0, recentObservations: [] })
        : null;

    const worldBankIndicators = wbResults.map(({ code, res }) => (
        res.ok
            ? parseWorldBankIndicatorResponse(res.data, code, defaultByCode.get(code) || null)
            : {
                code,
                name: defaultByCode.get(code)?.label || code,
                unit: defaultByCode.get(code)?.unit || null,
                latestYear: null,
                latestValue: null,
                previousYear: null,
                previousValue: null,
                yoyDelta: null,
                series: [],
                error: res.error,
            }
    ));

    const wbOkCount = wbResults.filter((w) => w.res.ok).length;
    const sourceStatus = {
        treasuryRates: ratesRes.skipped ? 'skipped' : (ratesRes.ok ? 'ok' : `error: ${ratesRes.error}`),
        debtToPenny: debtRes.skipped ? 'skipped' : (debtRes.ok ? 'ok' : `error: ${debtRes.error}`),
        worldBank: !includeWorldBank ? 'skipped' : (wbOkCount > 0 ? `ok (${wbOkCount}/${wbResults.length})` : 'error'),
    };

    const summary = {
        treasuryLatestDate: treasuryRates?.latestRecordDate || null,
        totalInterestBearingRatePct: treasuryRates?.totalInterestBearingRatePct ?? null,
        totalPublicDebtUsd: debtTrend?.totalPublicDebtUsd ?? null,
        debtLatestDate: debtTrend?.latestRecordDate || null,
        worldBankIndicatorsReturned: worldBankIndicators.filter((i) => i.latestValue !== null).length,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        country,
        treasuryRates,
        debtTrend,
        worldBankIndicators,
        sourceStatus,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
