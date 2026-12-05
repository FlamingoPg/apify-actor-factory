/**
 * Core business logic for `sec-edgar-filings-mcp`.
 * Pure, dependency-injectable module for official SEC EDGAR public API extraction,
 * XBRL KPI normalization, Form 4 insider XML parsing, and LLM-ready Markdown formatting.
 */

export const DEFAULT_SEC_USER_AGENT = 'ApifySecEdgarMcp/1.0 (ops@apify-actor-factory.io)';
export const SEC_TICKERS_URL = 'https://www.sec.gov/files/company_tickers.json';
export const SEC_SUBMISSIONS_BASE = 'https://data.sec.gov/submissions';
export const SEC_COMPANY_FACTS_BASE = 'https://data.sec.gov/api/xbrl/companyfacts';
export const SEC_ARCHIVES_BASE = 'https://www.sec.gov/Archives/edgar/data';

const TRANSACTION_CODE_LABELS = {
    P: 'Open-Market Purchase',
    S: 'Open-Market Sale',
    A: 'Grant / Award',
    D: 'Disposition to Issuer',
    F: 'Tax Withholding',
    M: 'Derivative Exercise / Conversion',
    G: 'Bona Fide Gift',
    C: 'Conversion of Derivative',
    J: 'Other Acquisition/Disposition',
    W: 'Will / Inheritance',
};

const XBRL_KPI_SPECS = [
    {
        key: 'revenue',
        label: 'Revenue',
        kind: 'flow',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: [
            'RevenueFromContractWithCustomerExcludingAssessedTax',
            'Revenues',
            'SalesRevenueNet',
            'RevenueFromContractWithCustomerIncludingAssessedTax',
        ],
    },
    {
        key: 'operatingIncome',
        label: 'Operating Income',
        kind: 'flow',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: ['OperatingIncomeLoss'],
    },
    {
        key: 'netIncome',
        label: 'Net Income',
        kind: 'flow',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: ['NetIncomeLoss', 'ProfitLoss'],
    },
    {
        key: 'epsDiluted',
        label: 'Diluted EPS',
        kind: 'flow',
        namespace: 'us-gaap',
        units: ['USD/shares'],
        concepts: ['EarningsPerShareDiluted'],
    },
    {
        key: 'epsBasic',
        label: 'Basic EPS',
        kind: 'flow',
        namespace: 'us-gaap',
        units: ['USD/shares'],
        concepts: ['EarningsPerShareBasic'],
    },
    {
        key: 'cashAndEquivalents',
        label: 'Cash & Equivalents',
        kind: 'instant',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: [
            'CashAndCashEquivalentsAtCarryingValue',
            'CashCashEquivalentsAndShortTermInvestments',
        ],
    },
    {
        key: 'totalAssets',
        label: 'Total Assets',
        kind: 'instant',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: ['Assets'],
    },
    {
        key: 'totalLiabilities',
        label: 'Total Liabilities',
        kind: 'instant',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: ['Liabilities'],
    },
    {
        key: 'stockholdersEquity',
        label: 'Stockholders Equity',
        kind: 'instant',
        namespace: 'us-gaap',
        units: ['USD'],
        concepts: [
            'StockholdersEquity',
            'StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest',
        ],
    },
    {
        key: 'sharesOutstanding',
        label: 'Shares Outstanding',
        kind: 'instant',
        namespace: 'dei',
        units: ['shares'],
        concepts: ['EntityCommonStockSharesOutstanding'],
        fallbackNamespace: 'us-gaap',
        fallbackConcepts: ['CommonStockSharesOutstanding'],
    },
];

export function normalizeSecUserAgent(userAgent) {
    const cleaned = String(userAgent || '').trim();
    if (!cleaned || cleaned.length < 8 || !cleaned.includes('@')) {
        return DEFAULT_SEC_USER_AGENT;
    }
    return cleaned;
}

export function normalizeInput(rawInput = {}) {
    const tickersRaw = Array.isArray(rawInput.tickers) ? rawInput.tickers : ['AAPL', 'NVDA'];
    const tickers = [...new Set(
        tickersRaw
            .map((t) => String(t || '').trim().toUpperCase())
            .filter(Boolean)
    )];

    if (tickers.length === 0) {
        throw new Error('Input "tickers" must contain at least one valid stock ticker or CIK.');
    }

    const formTypesRaw = Array.isArray(rawInput.formTypes) && rawInput.formTypes.length > 0
        ? rawInput.formTypes
        : ['10-K', '10-Q', '8-K', '4'];
    const formTypes = [...new Set(
        formTypesRaw
            .map((f) => String(f || '').trim().toUpperCase())
            .filter(Boolean)
    )];

    const maxFilingsPerTicker = clampInt(rawInput.maxFilingsPerTicker, 10, 1, 100);
    const includeFactsSummary = rawInput.includeFactsSummary !== false;
    const parseForm4Details = rawInput.parseForm4Details !== false;
    const maxForm4ParsesPerTicker = clampInt(rawInput.maxForm4ParsesPerTicker, 5, 0, 25);
    const allowedFormats = new Set(['json', 'mcp_markdown', 'both']);
    const outputFormat = allowedFormats.has(rawInput.outputFormat)
        ? rawInput.outputFormat
        : 'mcp_markdown';
    const userAgent = normalizeSecUserAgent(rawInput.userAgent);

    return {
        tickers,
        formTypes,
        maxFilingsPerTicker,
        includeFactsSummary,
        parseForm4Details,
        maxForm4ParsesPerTicker,
        outputFormat,
        userAgent,
    };
}

function clampInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

export function createRateLimiter({ maxRequestsPerSecond = 7.5, sleepImpl, nowImpl } = {}) {
    const minIntervalMs = Math.ceil(1000 / Math.min(8, Math.max(1, maxRequestsPerSecond)));
    const sleep = sleepImpl || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    const now = nowImpl || (() => Date.now());
    let nextAvailableAt = 0;

    return async function acquire() {
        const current = now();
        const waitMs = Math.max(0, nextAvailableAt - current);
        nextAvailableAt = Math.max(current, nextAvailableAt) + minIntervalMs;
        if (waitMs > 0) {
            await sleep(waitMs);
        }
    };
}

export async function fetchSecWithRetry(url, {
    userAgent = DEFAULT_SEC_USER_AGENT,
    accept = 'application/json',
    fetchImpl = fetch,
    rateLimiter = null,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    maxRetries = 3,
    timeoutMs = 20000,
} = {}) {
    let lastError = null;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        if (rateLimiter) await rateLimiter();

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const response = await fetchImpl(url, {
                method: 'GET',
                headers: {
                    'User-Agent': userAgent,
                    Accept: accept,
                    'Accept-Encoding': 'gzip, deflate',
                },
                signal: controller.signal,
            });
            clearTimeout(timer);

            if (response.ok) {
                return response;
            }

            if (response.status === 404) {
                const err = new Error(`SEC EDGAR 404 Not Found: ${url}`);
                err.status = 404;
                throw err;
            }

            if ((response.status === 429 || response.status >= 500) && attempt < maxRetries) {
                const retryAfter = Number(response.headers?.get?.('retry-after'));
                const backoffMs = Number.isFinite(retryAfter) && retryAfter > 0
                    ? retryAfter * 1000
                    : 500 * (2 ** attempt);
                await sleepImpl(backoffMs);
                continue;
            }

            const err = new Error(`SEC EDGAR HTTP ${response.status} for ${url}`);
            err.status = response.status;
            throw err;
        } catch (err) {
            clearTimeout(timer);
            lastError = err;
            if (err.status === 404 || attempt >= maxRetries) {
                throw err;
            }
            await sleepImpl(400 * (2 ** attempt));
        }
    }
    throw lastError;
}

export function buildTickerIndex(companyTickersJson) {
    const byTicker = new Map();
    const byCik = new Map();

    const entries = Array.isArray(companyTickersJson)
        ? companyTickersJson
        : Object.values(companyTickersJson || {});

    for (const row of entries) {
        if (!row || row.cik_str === undefined || !row.ticker) continue;
        const cik = String(row.cik_str).replace(/\D/g, '').padStart(10, '0');
        const ticker = String(row.ticker).trim().toUpperCase();
        const title = String(row.title || '').trim();
        const entry = { ticker, cik, companyName: title };
        if (!byTicker.has(ticker)) {
            byTicker.set(ticker, entry);
        }
        if (!byCik.has(cik)) {
            byCik.set(cik, entry);
        }
    }
    return { byTicker, byCik };
}

export function resolveTickerOrCik(identifier, tickerIndex) {
    const raw = String(identifier || '').trim().toUpperCase();
    const cikMatch = raw.match(/^(?:CIK)?(\d{1,10})$/);
    if (cikMatch) {
        const cik = cikMatch[1].padStart(10, '0');
        const known = tickerIndex.byCik.get(cik);
        return known || { ticker: `CIK${cik}`, cik, companyName: '' };
    }
    return tickerIndex.byTicker.get(raw) || null;
}

export function stripXslPrefix(primaryDocument) {
    if (!primaryDocument) return '';
    return String(primaryDocument).replace(/^xsl[^/]+\//i, '');
}

export function extractFilingsFromSubmissions(submissionsJson, {
    ticker,
    cik,
    formTypes,
    maxFilingsPerTicker,
}) {
    const recent = submissionsJson?.filings?.recent || {};
    const accessionNumbers = recent.accessionNumber || [];
    const forms = recent.form || [];
    const filingDates = recent.filingDate || [];
    const reportDates = recent.reportDate || [];
    const acceptanceDateTimes = recent.acceptanceDateTime || [];
    const primaryDocuments = recent.primaryDocument || [];
    const primaryDocDescriptions = recent.primaryDocDescription || [];
    const itemsList = recent.items || [];
    const sizes = recent.size || [];
    const isXbrlList = recent.isXBRL || [];

    const allowedForms = new Set(formTypes.map((f) => f.toUpperCase()));
    const companyName = submissionsJson?.name || '';
    const cikNumeric = String(Number(cik));

    const seenAccessions = new Set();
    const results = [];

    for (let i = 0; i < accessionNumbers.length; i += 1) {
        const form = String(forms[i] || '').trim().toUpperCase();
        if (!allowedForms.has(form)) continue;

        const accessionNumber = String(accessionNumbers[i] || '').trim();
        if (!accessionNumber || seenAccessions.has(accessionNumber)) continue;
        seenAccessions.add(accessionNumber);

        const accessionNoNoDash = accessionNumber.replace(/-/g, '');
        const primaryDocument = String(primaryDocuments[i] || '').trim();
        const rawDocument = stripXslPrefix(primaryDocument);
        const filingUrl = primaryDocument
            ? `${SEC_ARCHIVES_BASE}/${cikNumeric}/${accessionNoNoDash}/${primaryDocument}`
            : `${SEC_ARCHIVES_BASE}/${cikNumeric}/${accessionNoNoDash}/${accessionNumber}-index.htm`;
        const rawXmlUrl = form === '4' || form === '4/A'
            ? (rawDocument ? `${SEC_ARCHIVES_BASE}/${cikNumeric}/${accessionNoNoDash}/${rawDocument}` : null)
            : null;
        const indexUrl = `${SEC_ARCHIVES_BASE}/${cikNumeric}/${accessionNoNoDash}/${accessionNumber}-index.htm`;

        results.push({
            recordType: form === '4' || form === '4/A' ? 'sec_form4_filing' : 'sec_filing',
            ticker,
            cik,
            companyName,
            form,
            accessionNumber,
            filingDate: filingDates[i] || null,
            reportDate: reportDates[i] || null,
            acceptanceDateTime: acceptanceDateTimes[i] || null,
            primaryDocument: primaryDocument || null,
            primaryDocDescription: primaryDocDescriptions[i] || null,
            items: Array.isArray(itemsList[i]) ? itemsList[i] : [],
            sizeBytes: Number.isFinite(Number(sizes[i])) ? Number(sizes[i]) : null,
            isXBRL: Boolean(isXbrlList[i]),
            filingUrl,
            indexUrl,
            rawXmlUrl,
            insiderDetails: null,
        });

        if (results.length >= maxFilingsPerTicker) break;
    }

    return results;
}

function unescapeXml(str) {
    return String(str || '')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&apos;/g, "'")
        .trim();
}

function extractTagText(xml, tagName) {
    const regex = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'i');
    const match = xml.match(regex);
    if (!match) return null;
    const inner = match[1];
    const valueMatch = inner.match(/<value(?:\s[^>]*)?>([\s\S]*?)<\/value>/i);
    return unescapeXml(valueMatch ? valueMatch[1] : inner.replace(/<[^>]+>/g, ''));
}

function extractBlocks(xml, tagName) {
    const regex = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'gi');
    const blocks = [];
    let match;
    while ((match = regex.exec(xml)) !== null) {
        blocks.push(match[1]);
    }
    return blocks;
}

function parseBoolFlag(val) {
    if (val === null || val === undefined) return false;
    const s = String(val).trim().toLowerCase();
    return s === '1' || s === 'true';
}

function parseNumber(val) {
    if (val === null || val === undefined || val === '') return null;
    const n = Number(String(val).replace(/,/g, '').trim());
    return Number.isFinite(n) ? n : null;
}

export function parseForm4Xml(xmlText) {
    if (!xmlText || typeof xmlText !== 'string') {
        return null;
    }

    const ownerBlock = extractBlocks(xmlText, 'reportingOwner')[0] || '';
    const reportingOwner = {
        name: extractTagText(ownerBlock, 'rptOwnerName') || 'Unknown Insider',
        cik: extractTagText(ownerBlock, 'rptOwnerCik') || null,
        isDirector: parseBoolFlag(extractTagText(ownerBlock, 'isDirector')),
        isOfficer: parseBoolFlag(extractTagText(ownerBlock, 'isOfficer')),
        isTenPercentOwner: parseBoolFlag(extractTagText(ownerBlock, 'isTenPercentOwner')),
        officerTitle: extractTagText(ownerBlock, 'officerTitle') || null,
    };

    const parseTransactionBlock = (block, isDerivative) => {
        const securityTitle = extractTagText(block, 'securityTitle') || 'Common Stock';
        const transactionDate = extractTagText(block, 'transactionDate') || null;
        const transactionCode = (extractTagText(block, 'transactionCode') || '').toUpperCase() || null;
        const shares = parseNumber(extractTagText(block, 'transactionShares'));
        const pricePerShare = parseNumber(extractTagText(block, 'transactionPricePerShare'));
        const acquiredDisposedCode = (
            extractTagText(block, 'transactionAcquiredDisposedCode') || ''
        ).toUpperCase() || null;
        const sharesOwnedFollowing = parseNumber(
            extractTagText(block, 'sharesOwnedFollowingTransaction')
        );
        const estimatedValueUsd = (shares !== null && pricePerShare !== null)
            ? Number((shares * pricePerShare).toFixed(2))
            : null;

        return {
            securityTitle,
            isDerivative,
            transactionDate,
            transactionCode,
            transactionType: TRANSACTION_CODE_LABELS[transactionCode] || transactionCode || 'Unknown',
            acquiredDisposedCode,
            shares,
            pricePerShare,
            estimatedValueUsd,
            sharesOwnedFollowing,
        };
    };

    const transactions = [
        ...extractBlocks(xmlText, 'nonDerivativeTransaction').map((b) => parseTransactionBlock(b, false)),
        ...extractBlocks(xmlText, 'derivativeTransaction').map((b) => parseTransactionBlock(b, true)),
    ];

    let totalBoughtShares = 0;
    let totalSoldShares = 0;
    let totalBoughtUsd = 0;
    let totalSoldUsd = 0;

    for (const tx of transactions) {
        if (tx.transactionCode === 'P') {
            totalBoughtShares += tx.shares || 0;
            totalBoughtUsd += tx.estimatedValueUsd || 0;
        } else if (tx.transactionCode === 'S') {
            totalSoldShares += tx.shares || 0;
            totalSoldUsd += tx.estimatedValueUsd || 0;
        }
    }

    return {
        reportingOwner,
        transactionCount: transactions.length,
        totalOpenMarketPurchaseShares: Number(totalBoughtShares.toFixed(4)),
        totalOpenMarketPurchaseUsd: Number(totalBoughtUsd.toFixed(2)),
        totalOpenMarketSaleShares: Number(totalSoldShares.toFixed(4)),
        totalOpenMarketSaleUsd: Number(totalSoldUsd.toFixed(2)),
        transactions,
    };
}

function durationDays(start, end) {
    if (!start || !end) return null;
    const ms = Date.parse(end) - Date.parse(start);
    if (!Number.isFinite(ms)) return null;
    return Math.round(ms / 86400000);
}

function pickBestFacts(factsList, kind) {
    const valid = (factsList || []).filter((f) => (
        f && typeof f.val === 'number' && Number.isFinite(f.val) && f.end
    ));
    if (valid.length === 0) return null;

    const sortDesc = (a, b) => {
        const endCmp = String(b.end).localeCompare(String(a.end));
        if (endCmp !== 0) return endCmp;
        return String(b.filed || '').localeCompare(String(a.filed || ''));
    };

    if (kind === 'instant') {
        const sorted = [...valid].sort(sortDesc);
        const latest = sorted[0];
        const prior = sorted.find((f) => {
            const diffDays = durationDays(f.end, latest.end);
            return diffDays !== null && diffDays >= 320 && diffDays <= 410;
        });
        return {
            latest: formatFactPoint(latest),
            priorYear: prior ? formatFactPoint(prior) : null,
            yoyChangePct: computeYoY(latest.val, prior?.val),
        };
    }

    const annualCandidates = valid
        .filter((f) => {
            const days = durationDays(f.start, f.end);
            return (days !== null && days >= 330 && days <= 390)
                || (days === null && f.fp === 'FY' && (f.form === '10-K' || f.form === '20-F'));
        })
        .sort(sortDesc);

    const quarterlyCandidates = valid
        .filter((f) => {
            const days = durationDays(f.start, f.end);
            return days !== null && days >= 70 && days <= 110;
        })
        .sort(sortDesc);

    const latestAnnual = annualCandidates[0] || null;
    const priorAnnual = latestAnnual
        ? annualCandidates.find((f) => {
            const diff = durationDays(f.end, latestAnnual.end);
            return diff !== null && diff >= 320 && diff <= 410;
        })
        : null;

    const latestQuarter = quarterlyCandidates[0] || null;
    const priorYearQuarter = latestQuarter
        ? quarterlyCandidates.find((f) => {
            const diff = durationDays(f.end, latestQuarter.end);
            return diff !== null && diff >= 320 && diff <= 410;
        })
        : null;

    return {
        latestAnnual: latestAnnual ? formatFactPoint(latestAnnual) : null,
        priorAnnual: priorAnnual ? formatFactPoint(priorAnnual) : null,
        annualYoyChangePct: computeYoY(latestAnnual?.val, priorAnnual?.val),
        latestQuarter: latestQuarter ? formatFactPoint(latestQuarter) : null,
        priorYearQuarter: priorYearQuarter ? formatFactPoint(priorYearQuarter) : null,
        quarterYoyChangePct: computeYoY(latestQuarter?.val, priorYearQuarter?.val),
    };
}

function formatFactPoint(fact) {
    return {
        value: fact.val,
        start: fact.start || null,
        end: fact.end,
        fy: fact.fy || null,
        fp: fact.fp || null,
        form: fact.form || null,
        filed: fact.filed || null,
        accn: fact.accn || null,
    };
}

function computeYoY(current, previous) {
    if (typeof current !== 'number' || typeof previous !== 'number' || previous === 0) {
        return null;
    }
    return Number((((current - previous) / Math.abs(previous)) * 100).toFixed(2));
}

export function extractXbrlFactsSummary(companyFactsJson) {
    const factsRoot = companyFactsJson?.facts || {};
    const metrics = {};

    for (const spec of XBRL_KPI_SPECS) {
        const sources = [
            { ns: spec.namespace, concepts: spec.concepts },
            ...(spec.fallbackNamespace ? [{ ns: spec.fallbackNamespace, concepts: spec.fallbackConcepts || [] }] : []),
        ];

        let extracted = null;
        for (const source of sources) {
            const nsObj = factsRoot[source.ns];
            if (!nsObj) continue;
            for (const concept of source.concepts) {
                const conceptObj = nsObj[concept];
                if (!conceptObj?.units) continue;
                for (const unit of spec.units) {
                    const list = conceptObj.units[unit];
                    if (Array.isArray(list) && list.length > 0) {
                        const picked = pickBestFacts(list, spec.kind);
                        if (picked && (picked.latest || picked.latestAnnual || picked.latestQuarter)) {
                            extracted = {
                                label: spec.label,
                                concept: `${source.ns}:${concept}`,
                                unit,
                                ...picked,
                            };
                            break;
                        }
                    }
                }
                if (extracted) break;
            }
            if (extracted) break;
        }

        if (extracted) {
            metrics[spec.key] = extracted;
        }
    }

    return {
        entityName: companyFactsJson?.entityName || null,
        extractedMetricCount: Object.keys(metrics).length,
        metrics,
    };
}

function formatCompactUsd(val) {
    if (typeof val !== 'number' || !Number.isFinite(val)) return 'N/A';
    const abs = Math.abs(val);
    const sign = val < 0 ? '-' : '';
    if (abs >= 1e12) return `${sign}$${(abs / 1e12).toFixed(2)}T`;
    if (abs >= 1e9) return `${sign}$${(abs / 1e9).toFixed(2)}B`;
    if (abs >= 1e6) return `${sign}$${(abs / 1e6).toFixed(2)}M`;
    if (abs >= 1e3) return `${sign}$${(abs / 1e3).toFixed(1)}K`;
    return `${sign}$${abs.toFixed(2)}`;
}

function formatPct(pct) {
    if (typeof pct !== 'number' || !Number.isFinite(pct)) return 'N/A';
    return `${pct >= 0 ? '+' : ''}${pct.toFixed(2)}%`;
}

export function renderMarkdownDigest(result) {
    const lines = [
        '# SEC EDGAR Financial & Insider Intelligence Brief',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Companies Processed**: ${result.summary.companiesProcessed} / ${result.summary.tickersRequested}`,
        `- **Filings Extracted**: ${result.summary.filingsExtracted}`,
        `- **Form 4 Insider Transactions Parsed**: ${result.summary.form4TransactionsParsed}`,
        `- **XBRL KPI Summaries**: ${result.summary.xbrlSummariesExtracted}`,
        '',
    ];

    for (const company of result.companies) {
        lines.push(`## ${company.ticker} — ${company.companyName || 'Unknown Entity'} (CIK ${company.cik})`);
        lines.push('');
        if (company.sicDescription || company.exchanges?.length) {
            lines.push(
                `**Industry**: ${company.sicDescription || 'N/A'} | **Exchanges**: ${(company.exchanges || []).join(', ') || 'N/A'} | **Fiscal Year End**: ${company.fiscalYearEnd || 'N/A'}`
            );
            lines.push('');
        }

        if (company.factsSummary && company.factsSummary.extractedMetricCount > 0) {
            lines.push('### Key XBRL Financial Metrics');
            lines.push('');
            lines.push('| Metric | Latest Period | Value | YoY Change | Form |');
            lines.push('| :--- | :--- | ---: | ---: | :--- |');
            for (const metric of Object.values(company.factsSummary.metrics)) {
                const point = metric.latestAnnual || metric.latestQuarter || metric.latest;
                if (!point) continue;
                const yoy = metric.annualYoyChangePct ?? metric.quarterYoyChangePct ?? metric.yoyChangePct;
                const formattedVal = metric.unit === 'USD'
                    ? formatCompactUsd(point.value)
                    : metric.unit === 'USD/shares'
                        ? `$${point.value.toFixed(2)}`
                        : point.value.toLocaleString('en-US');
                lines.push(
                    `| ${metric.label} | ${point.end} (${point.fp || 'FY'}) | ${formattedVal} | ${formatPct(yoy)} | ${point.form || 'N/A'} |`
                );
            }
            lines.push('');
        }

        const companyFilings = result.records.filter(
            (r) => r.ticker === company.ticker && r.recordType !== 'sec_company_xbrl_summary'
        );
        if (companyFilings.length > 0) {
            lines.push('### Recent SEC Filings');
            lines.push('');
            lines.push('| Form | Filing Date | Period End | Description / Insider Activity | Link |');
            lines.push('| :--- | :--- | :--- | :--- | :--- |');
            for (const f of companyFilings) {
                let detail = f.primaryDocDescription || f.form;
                if (f.insiderDetails) {
                    const owner = f.insiderDetails.reportingOwner;
                    const buys = f.insiderDetails.totalOpenMarketPurchaseUsd;
                    const sells = f.insiderDetails.totalOpenMarketSaleUsd;
                    const parts = [owner.name + (owner.officerTitle ? ` (${owner.officerTitle})` : '')];
                    if (buys > 0) parts.push(`Buy ${formatCompactUsd(buys)}`);
                    if (sells > 0) parts.push(`Sell ${formatCompactUsd(sells)}`);
                    if (buys === 0 && sells === 0) parts.push(`${f.insiderDetails.transactionCount} tx`);
                    detail = parts.join(' — ');
                }
                lines.push(
                    `| ${f.form} | ${f.filingDate || 'N/A'} | ${f.reportDate || 'N/A'} | ${detail.replace(/\|/g, '/')} | [SEC](${f.filingUrl}) |`
                );
            }
            lines.push('');
        }
    }

    if (result.errors.length > 0) {
        lines.push('## Warnings & Skipped Tickers');
        lines.push('');
        for (const err of result.errors) {
            lines.push(`- **${err.ticker}**: ${err.error}`);
        }
        lines.push('');
    }

    return lines.join('\n').trim() + '\n';
}

export async function runSecEdgarExtraction(rawInput, {
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    nowImpl = () => Date.now(),
    maxRequestsPerSecond = 7.5,
    onFilingExtracted = null,
    onXbrlExtracted = null,
} = {}) {
    const input = normalizeInput(rawInput);
    const rateLimiter = createRateLimiter({ maxRequestsPerSecond, sleepImpl, nowImpl });
    const fetchOpts = {
        userAgent: input.userAgent,
        fetchImpl,
        rateLimiter,
        sleepImpl,
    };

    const tickersResp = await fetchSecWithRetry(SEC_TICKERS_URL, fetchOpts);
    const tickersJson = await tickersResp.json();
    const tickerIndex = buildTickerIndex(tickersJson);

    const companies = [];
    const records = [];
    const errors = [];

    let totalFilings = 0;
    let totalForm4Tx = 0;
    let totalXbrlSummaries = 0;

    for (const rawTicker of input.tickers) {
        const resolved = resolveTickerOrCik(rawTicker, tickerIndex);
        if (!resolved) {
            errors.push({ ticker: rawTicker, error: `Ticker or CIK "${rawTicker}" not found in SEC company_tickers.json` });
            continue;
        }

        try {
            const subUrl = `${SEC_SUBMISSIONS_BASE}/CIK${resolved.cik}.json`;
            const subResp = await fetchSecWithRetry(subUrl, fetchOpts);
            const subJson = await subResp.json();

            const companyName = subJson.name || resolved.companyName || rawTicker;
            const filings = extractFilingsFromSubmissions(subJson, {
                ticker: resolved.ticker,
                cik: resolved.cik,
                formTypes: input.formTypes,
                maxFilingsPerTicker: input.maxFilingsPerTicker,
            });

            let form4ParsedCount = 0;
            let companyBuyUsd = 0;
            let companySellUsd = 0;
            let companyForm4Tx = 0;

            for (const filing of filings) {
                if (
                    input.parseForm4Details
                    && (filing.form === '4' || filing.form === '4/A')
                    && filing.rawXmlUrl
                    && form4ParsedCount < input.maxForm4ParsesPerTicker
                ) {
                    try {
                        const xmlResp = await fetchSecWithRetry(filing.rawXmlUrl, {
                            ...fetchOpts,
                            accept: 'application/xml, text/xml, */*',
                        });
                        const xmlText = await xmlResp.text();
                        const parsed = parseForm4Xml(xmlText);
                        if (parsed) {
                            filing.insiderDetails = parsed;
                            form4ParsedCount += 1;
                            companyForm4Tx += parsed.transactionCount;
                            companyBuyUsd += parsed.totalOpenMarketPurchaseUsd;
                            companySellUsd += parsed.totalOpenMarketSaleUsd;
                            totalForm4Tx += parsed.transactionCount;
                        }
                    } catch (xmlErr) {
                        filing.insiderDetailsError = xmlErr.message;
                    }
                }

                records.push(filing);
                totalFilings += 1;
                if (onFilingExtracted) await onFilingExtracted(filing);
            }

            let factsSummary = null;
            if (input.includeFactsSummary) {
                try {
                    const factsUrl = `${SEC_COMPANY_FACTS_BASE}/CIK${resolved.cik}.json`;
                    const factsResp = await fetchSecWithRetry(factsUrl, fetchOpts);
                    const factsJson = await factsResp.json();
                    factsSummary = extractXbrlFactsSummary(factsJson);
                    const summaryRecord = {
                        recordType: 'sec_company_xbrl_summary',
                        ticker: resolved.ticker,
                        cik: resolved.cik,
                        companyName,
                        form: 'XBRL-FACTS',
                        filingDate: new Date(nowImpl()).toISOString().slice(0, 10),
                        reportDate: null,
                        filingUrl: factsUrl,
                        factsSummary,
                    };
                    records.push(summaryRecord);
                    totalXbrlSummaries += 1;
                    if (onXbrlExtracted) await onXbrlExtracted(summaryRecord);
                } catch (factsErr) {
                    errors.push({ ticker: resolved.ticker, error: `XBRL facts fetch failed: ${factsErr.message}` });
                }
            }

            companies.push({
                ticker: resolved.ticker,
                cik: resolved.cik,
                companyName,
                sic: subJson.sic || null,
                sicDescription: subJson.sicDescription || null,
                exchanges: Array.isArray(subJson.exchanges) ? subJson.exchanges : [],
                fiscalYearEnd: subJson.fiscalYearEnd || null,
                filingCount: filings.length,
                factsSummary,
                insiderSummary: {
                    form4FilingsParsed: form4ParsedCount,
                    transactionsParsed: companyForm4Tx,
                    totalOpenMarketPurchaseUsd: Number(companyBuyUsd.toFixed(2)),
                    totalOpenMarketSaleUsd: Number(companySellUsd.toFixed(2)),
                },
            });
        } catch (err) {
            errors.push({ ticker: resolved.ticker, error: err.message });
        }
    }

    const result = {
        actor: 'sec-edgar-filings-mcp',
        generatedAt: new Date(nowImpl()).toISOString(),
        input: {
            tickers: input.tickers,
            formTypes: input.formTypes,
            maxFilingsPerTicker: input.maxFilingsPerTicker,
            includeFactsSummary: input.includeFactsSummary,
            parseForm4Details: input.parseForm4Details,
            outputFormat: input.outputFormat,
        },
        companies,
        records,
        errors,
        summary: {
            tickersRequested: input.tickers.length,
            companiesProcessed: companies.length,
            filingsExtracted: totalFilings,
            form4TransactionsParsed: totalForm4Tx,
            xbrlSummariesExtracted: totalXbrlSummaries,
        },
        markdown: null,
    };

    if (input.outputFormat === 'mcp_markdown' || input.outputFormat === 'both') {
        result.markdown = renderMarkdownDigest(result);
    }

    return result;
}
