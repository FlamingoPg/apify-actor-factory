import test from 'node:test';
import assert from 'node:assert/strict';

import { createX402GatewayServer } from '../src/x402_gateway/server.js';
import { decodeBase64Json, encodeBase64Json } from '../src/x402_gateway/middleware.js';

const TEST_WALLET = '0x111122223333444455556666777788889999AaBb';
const TEST_TOKEN = 'unit-test-secret-402';
const FIXED_NOW_MS = Date.parse('2026-12-06T00:00:00.000Z');

function makeMockResp(data, status = 200, headers = {}) {
    const headerMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: headerMap,
        json: async () => data,
        text: async () => (typeof data === 'string' ? data : JSON.stringify(data)),
    };
}

function createOfflineUpstreamFetch() {
    return async (url) => {
        if (url.includes('company_tickers.json')) {
            return makeMockResp({ '0': { cik_str: 320193, ticker: 'AAPL', title: 'Apple Inc.' } });
        }
        if (url.includes('/submissions/CIK0000320193.json')) {
            return makeMockResp({
                cik: '320193',
                name: 'Apple Inc.',
                sic: '3571',
                sicDescription: 'Electronic Computers',
                exchanges: ['Nasdaq'],
                fiscalYearEnd: '0928',
                filings: {
                    recent: {
                        accessionNumber: ['0000320193-26-000101'],
                        filingDate: ['2026-11-01'],
                        reportDate: ['2026-09-26'],
                        acceptanceDateTime: ['2026-11-01T21:00:00.000Z'],
                        form: ['10-K'],
                        primaryDocument: ['aapl-20260926.htm'],
                        primaryDocDescription: ['10-K'],
                        items: [[]],
                        size: [100000],
                        isXBRL: [1],
                    },
                },
            });
        }
        if (url.includes('/companyfacts/CIK0000320193.json')) {
            return makeMockResp({
                entityName: 'Apple Inc.',
                facts: {
                    'us-gaap': {
                        Revenues: {
                            units: {
                                USD: [
                                    { start: '2025-09-28', end: '2026-09-26', val: 450000000000, fy: 2026, fp: 'FY', form: '10-K', filed: '2026-11-01' },
                                ],
                            },
                        },
                    },
                },
            });
        }
        if (url.includes('crt.sh')) {
            return makeMockResp([
                {
                    id: 1,
                    issuer_name: "C=US, O=Let's Encrypt, CN=R10",
                    common_name: 'api.example.com',
                    name_value: 'api.example.com',
                    not_before: '2026-10-01T00:00:00',
                    not_after: '2026-12-20T00:00:00',
                    serial_number: '1122',
                },
            ]);
        }
        if (url.includes('rdap.org')) {
            return makeMockResp({
                ldhName: 'EXAMPLE.COM',
                status: ['client transfer prohibited'],
                events: [{ eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }],
                entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'IANA']]] }],
                nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }],
                secureDNS: { delegationSigned: true },
            });
        }
        if (url.endsWith('/repos/acme/sdk')) {
            return makeMockResp({
                full_name: 'acme/sdk',
                stargazers_count: 2500,
                forks_count: 150,
                open_issues_count: 20,
                license: { spdx_id: 'MIT' },
                pushed_at: '2026-12-05T00:00:00Z',
                html_url: 'https://github.com/acme/sdk',
            }, 200, { 'x-ratelimit-limit': 60, 'x-ratelimit-remaining': 58 });
        }
        if (url.includes('/repos/acme/sdk/releases')) {
            return makeMockResp([
                {
                    tag_name: 'v2.0.0',
                    name: 'v2.0.0',
                    published_at: '2026-12-01T00:00:00Z',
                    draft: false,
                    body: '- Added x402 USDC payment support',
                    html_url: 'https://github.com/acme/sdk/releases/tag/v2.0.0',
                },
            ], 200, { 'x-ratelimit-limit': 60, 'x-ratelimit-remaining': 57 });
        }
        if (url.includes('/repos/acme/sdk/issues')) {
            return makeMockResp([
                {
                    number: 7,
                    title: 'Implement Base USDC settlement',
                    state: 'open',
                    comments: 5,
                    reactions: { total_count: 8, '+1': 7 },
                    labels: [{ name: 'bounty' }],
                    body: '/bounty $500 via Algora',
                    html_url: 'https://github.com/acme/sdk/issues/7',
                },
            ], 200, { 'x-ratelimit-limit': 60, 'x-ratelimit-remaining': 56 });
        }
        if (url.includes('/search/issues')) {
            return makeMockResp({ items: [] }, 200, { 'x-ratelimit-limit': 10, 'x-ratelimit-remaining': 9 });
        }
        return makeMockResp({}, 404);
    };
}

async function startEphemeralGateway(options = {}) {
    const { server, config } = createX402GatewayServer({
        configOptions: {
            payToAddress: TEST_WALLET,
            network: options.network || 'eip155:8453',
            testBypassToken: options.testBypassToken === undefined ? TEST_TOKEN : options.testBypassToken,
            facilitatorUrl: 'https://facilitator.mock.local',
            ...options.configOptions,
        },
        fetchImpl: options.fetchImpl || createOfflineUpstreamFetch(),
        facilitatorFetchImpl: options.facilitatorFetchImpl,
        sleepImpl: async () => {},
        nowImpl: () => FIXED_NOW_MS,
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;
    return {
        baseUrl,
        config,
        close: () => new Promise((resolve) => server.close(resolve)),
    };
}

test('GET /.well-known/x402.json exposes Bazaar & payapi.market discovery manifest with Base USDC config', async () => {
    const gw = await startEphemeralGateway();
    try {
        const res = await fetch(`${gw.baseUrl}/.well-known/x402.json`);
        assert.equal(res.status, 200);
        const manifest = await res.json();

        assert.equal(manifest.x402Version, 2);
        assert.equal(manifest.payment.network, 'eip155:8453');
        assert.equal(manifest.payment.asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
        assert.equal(manifest.payment.assetSymbol, 'USDC');
        assert.equal(manifest.payment.payTo, TEST_WALLET);
        assert.equal(manifest.discovery.bazaarCompatible, true);
        assert.equal(manifest.discovery.payApiMarketCompatible, true);
        assert.equal(manifest.endpoints.length, 10);

        const paths = manifest.endpoints.map((e) => e.path).sort();
        assert.deepEqual(paths, [
            '/api/arxiv-openalex-intel',
            '/api/defi-protocol-risk',
            '/api/dns-email-security',
            '/api/entity-compliance',
            '/api/github-intel',
            '/api/pkg-supply-chain',
            '/api/sec-edgar',
            '/api/ssl-recon',
            '/api/us-macro-treasury',
            '/api/webpage-markdown',
        ]);

        for (const ep of manifest.endpoints) {
            assert.ok(ep.inputSchema?.properties);
            assert.ok(ep.outputSchema?.properties);
            assert.ok(Number(ep.pricing.priceUsd) <= 0.10, `${ep.path} must be priced <= $0.10 USDC`);
            assert.equal(ep.accepts[0].payTo, TEST_WALLET);
            assert.equal(ep.accepts[0].scheme, 'exact');
        }
    } finally {
        await gw.close();
    }
});

test('Unpaid requests to all 10 endpoints return standard HTTP 402 Payment Required + PAYMENT-REQUIRED header', async () => {
    const gw = await startEphemeralGateway();
    try {
        const expectations = [
            { path: '/api/sec-edgar', atomic: '50000', usd: '0.05' },
            { path: '/api/ssl-recon', atomic: '30000', usd: '0.03' },
            { path: '/api/github-intel', atomic: '40000', usd: '0.04' },
            { path: '/api/dns-email-security', atomic: '20000', usd: '0.02' },
            { path: '/api/pkg-supply-chain', atomic: '30000', usd: '0.03' },
            { path: '/api/entity-compliance', atomic: '50000', usd: '0.05' },
            { path: '/api/defi-protocol-risk', atomic: '40000', usd: '0.04' },
            { path: '/api/arxiv-openalex-intel', atomic: '40000', usd: '0.04' },
            { path: '/api/us-macro-treasury', atomic: '30000', usd: '0.03' },
            { path: '/api/webpage-markdown', atomic: '20000', usd: '0.02' },
        ];

        for (const exp of expectations) {
            const res = await fetch(`${gw.baseUrl}${exp.path}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({}),
            });
            assert.equal(res.status, 402, `${exp.path} must return 402 when unpaid`);
            const headerRaw = res.headers.get('payment-required');
            assert.ok(headerRaw, 'PAYMENT-REQUIRED base64 header must be set');
            const decodedHeader = decodeBase64Json(headerRaw);
            const body = await res.json();

            assert.equal(body.x402Version, 2);
            assert.equal(body.accepts.length, 1);
            assert.equal(body.accepts[0].network, 'eip155:8453');
            assert.equal(body.accepts[0].asset, '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913');
            assert.equal(body.accepts[0].payTo, TEST_WALLET);
            assert.equal(body.accepts[0].maxAmountRequired, exp.atomic);
            assert.equal(body.accepts[0].priceUsd, exp.usd);
            assert.deepEqual(decodedHeader.accepts[0].maxAmountRequired, exp.atomic);
        }
    } finally {
        await gw.close();
    }
});

test('Solana network configuration quotes Solana Mainnet USDC mint accurately', async () => {
    const solWallet = '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin';
    const gw = await startEphemeralGateway({
        network: 'solana',
        configOptions: { payToAddress: solWallet },
    });
    try {
        const res = await fetch(`${gw.baseUrl}/api/ssl-recon`, { method: 'POST' });
        assert.equal(res.status, 402);
        const body = await res.json();
        assert.equal(body.accepts[0].network, 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
        assert.equal(body.accepts[0].asset, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
        assert.equal(body.accepts[0].payTo, solWallet);
    } finally {
        await gw.close();
    }
});

test('Rejects underpaid, wrong-network, or malformed X-PAYMENT credentials with HTTP 402', async () => {
    const gw = await startEphemeralGateway();
    try {
        // Underpaid
        const underpaid = encodeBase64Json({
            testToken: TEST_TOKEN,
            network: 'eip155:8453',
            payTo: TEST_WALLET,
            amount: '1000', // < 50000
        });
        const r1 = await fetch(`${gw.baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: { 'X-PAYMENT': underpaid },
            body: JSON.stringify({ tickers: ['AAPL'] }),
        });
        assert.equal(r1.status, 402);
        const b1 = await r1.json();
        assert.match(b1.error, /Insufficient payment/i);

        // Wrong network
        const wrongNet = encodeBase64Json({
            testToken: TEST_TOKEN,
            network: 'solana',
            payTo: TEST_WALLET,
            amount: '50000',
        });
        const r2 = await fetch(`${gw.baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: { 'PAYMENT-SIGNATURE': wrongNet },
            body: JSON.stringify({ tickers: ['AAPL'] }),
        });
        assert.equal(r2.status, 402);
        const b2 = await r2.json();
        assert.match(b2.error, /Network mismatch/i);
    } finally {
        await gw.close();
    }
});

test('Valid X-PAYMENT / PAYMENT-SIGNATURE credentials unlock all 3 core.js endpoints with settlement receipts', async () => {
    const gw = await startEphemeralGateway();
    try {
        // 1. SEC EDGAR via X-PAYMENT test bypass
        const secRes = await fetch(`${gw.baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-PAYMENT': `test:${TEST_TOKEN}`,
            },
            body: JSON.stringify({ tickers: ['AAPL'], formTypes: ['10-K'], includeFactsSummary: true }),
        });
        assert.equal(secRes.status, 200);
        const secReceiptHeader = decodeBase64Json(secRes.headers.get('x-payment-response'));
        const secBody = await secRes.json();
        assert.equal(secBody.summary.filingsExtracted, 1);
        assert.equal(secBody.x402Billing.settled, true);
        assert.equal(secBody.x402Billing.priceUsd, '0.05');
        assert.equal(secBody.x402Billing.amountAtomic, '50000');
        assert.equal(secReceiptHeader.payTo, TEST_WALLET);

        // 2. SSL Recon via GET + PAYMENT-SIGNATURE signed test payload
        const sslCred = encodeBase64Json({
            testToken: TEST_TOKEN,
            network: 'eip155:8453',
            payTo: TEST_WALLET,
            amount: '30000',
            payer: '0xBuyer00000000000000000000000000000000042',
        });
        const sslRes = await fetch(`${gw.baseUrl}/api/ssl-recon?domains=example.com&expiryWarningDays=30`, {
            method: 'GET',
            headers: { 'PAYMENT-SIGNATURE': sslCred },
        });
        assert.equal(sslRes.status, 200);
        const sslBody = await sslRes.json();
        assert.equal(sslBody.summary.totalSubdomainsReturned, 1);
        assert.equal(sslBody.summary.totalExpiryAlerts, 1);
        assert.equal(sslBody.x402Billing.payer, '0xBuyer00000000000000000000000000000000042');
        assert.equal(sslBody.x402Billing.amountAtomic, '30000');

        // 3. GitHub Intel via POST + PAYMENT-SIGNATURE
        const ghRes = await fetch(`${gw.baseUrl}/api/github-intel`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'PAYMENT-SIGNATURE': `test:${TEST_TOKEN}`,
            },
            body: JSON.stringify({ repos: ['acme/sdk'], mode: 'full' }),
        });
        assert.equal(ghRes.status, 200);
        const ghBody = await ghRes.json();
        assert.equal(ghBody.summary.bountiesFound, 1);
        assert.equal(ghBody.summary.totalBountyValueUsd, 500);
        assert.equal(ghBody.x402Billing.priceUsd, '0.04');
    } finally {
        await gw.close();
    }
});

test('Production facilitator /verify + /settle path settles valid x402 payment payloads', async () => {
    const facilitatorCalls = [];
    const mockFacilitatorFetch = async (url, init) => {
        facilitatorCalls.push({ url, body: JSON.parse(init.body) });
        if (url.endsWith('/verify')) {
            return makeMockResp({ isValid: true, payer: '0xRealPayer123' });
        }
        if (url.endsWith('/settle')) {
            return makeMockResp({ success: true, transaction: '0xbase_tx_hash_999', payer: '0xRealPayer123' });
        }
        return makeMockResp({}, 404);
    };

    const gw = await startEphemeralGateway({
        testBypassToken: null, // production mode: no test bypass
        facilitatorFetchImpl: mockFacilitatorFetch,
    });
    try {
        const signedPayload = encodeBase64Json({
            x402Version: 2,
            scheme: 'exact',
            network: 'eip155:8453',
            payload: {
                signature: '0xdeadbeef',
                authorization: { from: '0xRealPayer123', to: TEST_WALLET, value: '40000' },
            },
        });

        const res = await fetch(`${gw.baseUrl}/api/github-intel`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'PAYMENT-SIGNATURE': signedPayload,
            },
            body: JSON.stringify({ repos: ['acme/sdk'], mode: 'releases' }),
        });
        assert.equal(res.status, 200);
        const body = await res.json();
        assert.equal(facilitatorCalls.length, 2);
        assert.ok(facilitatorCalls[0].url.endsWith('/verify'));
        assert.ok(facilitatorCalls[1].url.endsWith('/settle'));
        assert.equal(body.x402Billing.verificationMode, 'facilitator_settled');
        assert.equal(body.x402Billing.transaction, '0xbase_tx_hash_999');
        assert.equal(body.x402Billing.payer, '0xRealPayer123');
    } finally {
        await gw.close();
    }
});

test('POST /mcp allows free tools/list discovery and enforces x402 payment on tools/call', async () => {
    const gw = await startEphemeralGateway();
    try {
        // Free tools/list
        const listRes = await fetch(`${gw.baseUrl}/mcp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
        });
        assert.equal(listRes.status, 200);
        const listBody = await listRes.json();
        assert.equal(listBody.result.tools.length, 10);
        assert.equal(listBody.result.tools[0].annotations.x402Network, 'eip155:8453');

        // Unpaid tools/call -> 402
        const unpaidRes = await fetch(`${gw.baseUrl}/mcp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                jsonrpc: '2.0',
                id: 2,
                method: 'tools/call',
                params: { name: 'sec_edgar_filings_mcp', arguments: { tickers: ['AAPL'] } },
            }),
        });
        assert.equal(unpaidRes.status, 402);

        // Paid tools/call -> 200 + MCP content + x402Billing
        const paidRes = await fetch(`${gw.baseUrl}/mcp`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'PAYMENT-SIGNATURE': `test:${TEST_TOKEN}`,
            },
            body: JSON.stringify({
                jsonrpc: '2.0',
                id: 3,
                method: 'tools/call',
                params: { name: 'sec_edgar_filings_mcp', arguments: { tickers: ['AAPL'], formTypes: ['10-K'] } },
            }),
        });
        assert.equal(paidRes.status, 200);
        const paidBody = await paidRes.json();
        assert.equal(paidBody.result.content[0].type, 'text');
        assert.ok(paidBody.result.content[0].text.includes('SEC EDGAR'));
        assert.equal(paidBody.result.x402Billing.settled, true);
        assert.equal(paidBody.result.x402Billing.amountAtomic, '50000');
    } finally {
        await gw.close();
    }
});
