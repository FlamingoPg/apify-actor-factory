import test from 'node:test';
import assert from 'node:assert/strict';
import {
    extractXbrlFactsSummary,
    parseForm4Xml,
    stripXslPrefix,
} from '../actors/sec-edgar-filings-mcp/src/core.js';
import { ACTOR_DIR, executeActor } from '../actors/sec-edgar-filings-mcp/src/main.js';
import { createActorRuntime } from '../packages/actor-runtime/runtime.js';

const MOCK_TICKERS_JSON = {
    '0': { cik_str: 320193, ticker: 'AAPL', title: 'Apple Inc.' },
    '1': { cik_str: 1045810, ticker: 'NVDA', title: 'NVIDIA CORP' },
};

const MOCK_SUBMISSIONS_AAPL = {
    cik: '320193',
    name: 'Apple Inc.',
    sic: '3571',
    sicDescription: 'Electronic Computers',
    exchanges: ['Nasdaq'],
    fiscalYearEnd: '0928',
    filings: {
        recent: {
            accessionNumber: [
                '0000320193-26-000101',
                '0000320193-26-000101', // duplicate to test dedupe
                '0000320193-26-000090',
                '0000320193-26-000080',
                '0000320193-26-000070',
            ],
            filingDate: ['2026-11-01', '2026-11-01', '2026-10-15', '2026-08-02', '2026-07-01'],
            reportDate: ['2026-09-26', '2026-09-26', '2026-10-13', '2026-06-27', '2026-07-01'],
            acceptanceDateTime: [
                '2026-11-01T21:00:00.000Z',
                '2026-11-01T21:00:00.000Z',
                '2026-10-15T22:30:00.000Z',
                '2026-08-02T20:00:00.000Z',
                '2026-07-01T16:00:00.000Z',
            ],
            form: ['10-K', '10-K', '4', '10-Q', 'S-8'],
            primaryDocument: [
                'aapl-20260926.htm',
                'aapl-20260926.htm',
                'xslF345X05/wk-form4_176056.xml',
                'aapl-20260627.htm',
                's8.htm',
            ],
            primaryDocDescription: ['10-K Annual Report', '10-K Annual Report', 'FORM 4', '10-Q Quarterly Report', 'S-8'],
            items: [[], [], [], [], []],
            size: [1523400, 1523400, 14500, 823000, 50000],
            isXBRL: [1, 1, 0, 1, 0],
        },
    },
};

const MOCK_FORM4_XML = `<?xml version="1.0"?>
<ownershipDocument>
  <reportingOwner>
    <reportingOwnerId>
      <rptOwnerCik>0001214156</rptOwnerCik>
      <rptOwnerName>COOK TIMOTHY D</rptOwnerName>
    </reportingOwnerId>
    <reportingOwnerRelationship>
      <isDirector>1</isDirector>
      <isOfficer>1</isOfficer>
      <isTenPercentOwner>0</isTenPercentOwner>
      <officerTitle>Chief Executive Officer</officerTitle>
    </reportingOwnerRelationship>
  </reportingOwner>
  <nonDerivativeTable>
    <nonDerivativeTransaction>
      <securityTitle><value>Common Stock</value></securityTitle>
      <transactionDate><value>2026-10-13</value></transactionDate>
      <transactionCoding><transactionCode>S</transactionCode></transactionCoding>
      <transactionAmounts>
        <transactionShares><value>50000</value></transactionShares>
        <transactionPricePerShare><value>225.50</value></transactionPricePerShare>
        <transactionAcquiredDisposedCode><value>D</value></transactionAcquiredDisposedCode>
      </transactionAmounts>
      <postTransactionAmounts>
        <sharesOwnedFollowingTransaction><value>3200000</value></sharesOwnedFollowingTransaction>
      </postTransactionAmounts>
    </nonDerivativeTransaction>
    <nonDerivativeTransaction>
      <securityTitle><value>Common Stock</value></securityTitle>
      <transactionDate><value>2026-10-14</value></transactionDate>
      <transactionCoding><transactionCode>P</transactionCode></transactionCoding>
      <transactionAmounts>
        <transactionShares><value>1000</value></transactionShares>
        <transactionPricePerShare><value>220.00</value></transactionPricePerShare>
        <transactionAcquiredDisposedCode><value>A</value></transactionAcquiredDisposedCode>
      </transactionAmounts>
      <postTransactionAmounts>
        <sharesOwnedFollowingTransaction><value>3201000</value></sharesOwnedFollowingTransaction>
      </postTransactionAmounts>
    </nonDerivativeTransaction>
  </nonDerivativeTable>
</ownershipDocument>`;

const MOCK_COMPANY_FACTS_AAPL = {
    entityName: 'Apple Inc.',
    facts: {
        'us-gaap': {
            RevenueFromContractWithCustomerExcludingAssessedTax: {
                units: {
                    USD: [
                        { start: '2024-09-29', end: '2025-09-27', val: 400000000000, fy: 2025, fp: 'FY', form: '10-K', filed: '2025-11-01' },
                        { start: '2025-09-28', end: '2026-09-26', val: 440000000000, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                        { start: '2026-03-29', end: '2026-06-27', val: 105000000000, fy: 2026, fp: 'Q3', form: '10-Q', filed: '2026-08-02' },
                    ],
                },
            },
            NetIncomeLoss: {
                units: {
                    USD: [
                        { start: '2024-09-29', end: '2025-09-27', val: 100000000000, fy: 2025, fp: 'FY', form: '10-K', filed: '2025-11-01' },
                        { start: '2025-09-28', end: '2026-09-26', val: 112000000000, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                    ],
                },
            },
            CashAndCashEquivalentsAtCarryingValue: {
                units: {
                    USD: [
                        { end: '2025-09-27', val: 30000000000, fy: 2025, fp: 'FY', form: '10-K', filed: '2025-11-01' },
                        { end: '2026-09-26', val: 36000000000, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                    ],
                },
            },
            EarningsPerShareDiluted: {
                units: {
                    'USD/shares': [
                        { start: '2024-09-29', end: '2025-09-27', val: 6.5, fy: 2025, fp: 'FY', form: '10-K', filed: '2025-11-01' },
                        { start: '2025-09-28', end: '2026-09-26', val: 7.45, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                    ],
                },
            },
        },
        dei: {
            EntityCommonStockSharesOutstanding: {
                units: {
                    shares: [
                        { end: '2026-10-20', val: 15100000000, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                    ],
                },
            },
        },
    },
};

function makeJsonResponse(data, status = 200) {
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: new Map(),
        json: async () => data,
        text: async () => JSON.stringify(data),
    };
}

function makeTextResponse(text, status = 200) {
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: new Map(),
        text: async () => text,
    };
}

test('stripXslPrefix removes SEC Form 4 stylesheet path prefix', () => {
    assert.equal(stripXslPrefix('xslF345X05/wk-form4_176056.xml'), 'wk-form4_176056.xml');
    assert.equal(stripXslPrefix('form4.xml'), 'form4.xml');
});

test('parseForm4Xml extracts insider identity, roles, and USD purchase/sale totals', () => {
    const parsed = parseForm4Xml(MOCK_FORM4_XML);
    assert.equal(parsed.reportingOwner.name, 'COOK TIMOTHY D');
    assert.equal(parsed.reportingOwner.isOfficer, true);
    assert.equal(parsed.reportingOwner.officerTitle, 'Chief Executive Officer');
    assert.equal(parsed.transactionCount, 2);
    assert.equal(parsed.totalOpenMarketSaleShares, 50000);
    assert.equal(parsed.totalOpenMarketSaleUsd, 11275000);
    assert.equal(parsed.totalOpenMarketPurchaseShares, 1000);
    assert.equal(parsed.totalOpenMarketPurchaseUsd, 220000);
});

test('extractXbrlFactsSummary computes normalized KPIs and exact YoY growth', () => {
    const summary = extractXbrlFactsSummary(MOCK_COMPANY_FACTS_AAPL);
    assert.equal(summary.extractedMetricCount, 5);
    assert.equal(summary.metrics.revenue.latestAnnual.value, 440000000000);
    assert.equal(summary.metrics.revenue.annualYoyChangePct, 10);
    assert.equal(summary.metrics.netIncome.annualYoyChangePct, 12);
    assert.equal(summary.metrics.cashAndEquivalents.yoyChangePct, 20);
    assert.equal(summary.metrics.epsDiluted.latestAnnual.value, 7.45);
});

test('sec-edgar-filings-mcp end-to-end execution, dedupe, Markdown & exact PPE billing', async () => {
    const seenHeaders = [];
    const mockFetch = async (url, init) => {
        seenHeaders.push(init.headers['User-Agent']);
        if (url.endsWith('company_tickers.json')) return makeJsonResponse(MOCK_TICKERS_JSON);
        if (url.endsWith('CIK0000320193.json') && url.includes('/submissions/')) {
            return makeJsonResponse(MOCK_SUBMISSIONS_AAPL);
        }
        if (url.endsWith('CIK0000320193.json') && url.includes('/companyfacts/')) {
            return makeJsonResponse(MOCK_COMPANY_FACTS_AAPL);
        }
        if (url.endsWith('/wk-form4_176056.xml')) {
            return makeTextResponse(MOCK_FORM4_XML);
        }
        return makeJsonResponse({}, 404);
    };

    const { result, billing, datasetItems } = await executeActor({
        inMemoryOnly: true,
        forceStandalone: true,
        inputOverride: {
            tickers: ['AAPL', 'UNKNOWNTICKER'],
            formTypes: ['10-K', '10-Q', '4'],
            maxFilingsPerTicker: 10,
            includeFactsSummary: true,
            parseForm4Details: true,
            outputFormat: 'mcp_markdown',
        },
        fetchImpl: mockFetch,
        sleepImpl: async () => {},
        nowImpl: () => Date.parse('2026-12-06T00:00:00.000Z'),
    });

    // Verify compliant User-Agent sent on every request
    assert.ok(seenHeaders.length === 4);
    for (const ua of seenHeaders) {
        assert.match(ua, /@/);
    }

    // 10-K deduped (2 -> 1), Form 4 (1), 10-Q (1), S-8 filtered out -> 3 filings + 1 XBRL summary = 4 dataset records
    assert.equal(result.summary.companiesProcessed, 1);
    assert.equal(result.summary.filingsExtracted, 3);
    assert.equal(result.summary.form4TransactionsParsed, 2);
    assert.equal(result.summary.xbrlSummariesExtracted, 1);
    assert.equal(result.errors.length, 1);
    assert.equal(datasetItems.length, 4);

    // Verify Markdown bundle content
    assert.ok(result.markdown.includes('# SEC EDGAR Financial & Insider Intelligence Brief'));
    assert.ok(result.markdown.includes('$440.00B'));
    assert.ok(result.markdown.includes('+10.00%'));
    assert.ok(result.markdown.includes('COOK TIMOTHY D'));

    // Exact PPE billing math:
    // actor-start (1 * 0.005) + filing-extracted (3 * 0.004) + xbrl-facts-extracted (1 * 0.015) + mcp-bundle-generated (1 * 0.010)
    // = 0.005 + 0.012 + 0.015 + 0.010 = 0.042 USD
    assert.equal(billing.byEvent['actor-start'].count, 1);
    assert.equal(billing.byEvent['filing-extracted'].count, 3);
    assert.equal(billing.byEvent['xbrl-facts-extracted'].count, 1);
    assert.equal(billing.byEvent['mcp-bundle-generated'].count, 1);
    assert.equal(billing.totalChargedUsd, 0.042);
});

test('PPE runtime enforces maxTotalChargeUsd budget cap accurately', async () => {
    const rt = createActorRuntime({
        actorDir: ACTOR_DIR,
        inMemoryOnly: true,
        forceStandalone: true,
        maxTotalChargeUsd: 0.01,
    });
    await rt.init();
    const r1 = await rt.charge({ eventName: 'actor-start', count: 1 }); // 0.005
    assert.equal(r1.chargedCount, 1);
    assert.equal(r1.eventChargeLimitReached, false);

    const r2 = await rt.charge({ eventName: 'filing-extracted', count: 3 }); // needs 0.012, only 0.005 left -> 1 allowed
    assert.equal(r2.chargedCount, 1);
    assert.equal(r2.eventChargeLimitReached, true);
    assert.equal(rt.getChargeSummary().totalChargedUsd, 0.009);
});
