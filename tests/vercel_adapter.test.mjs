import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable } from 'node:stream';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import vercelDefaultHandler, { createVercelHandler } from '../api/index.js';
import { CDP_FACILITATOR_URL, verifyCdpJwt } from '../src/x402_gateway/cdp_auth.js';
import { REPO_ROOT } from '../src/x402_gateway/config.js';
import { decodeBase64Json, encodeBase64Json } from '../src/x402_gateway/middleware.js';

const TEST_WALLET = '0x111122223333444455556666777788889999AaBb';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const PAYAI_FACILITATOR_URL = 'https://facilitator.payai.network';
const TEST_CDP_KEY_ID = 'organizations/org-vercel-123/apiKeys/key-vercel-456';

function createMockRes() {
    const headers = {};
    let statusCode = 200;
    let bodyBuffer = Buffer.alloc(0);
    let ended = false;

    const res = {
        get statusCode() {
            return statusCode;
        },
        set statusCode(code) {
            statusCode = code;
        },
        setHeader(name, value) {
            headers[String(name).toLowerCase()] = String(value);
        },
        writeHead(code, hdrs = {}) {
            statusCode = code;
            for (const [k, v] of Object.entries(hdrs)) {
                headers[String(k).toLowerCase()] = String(v);
            }
            return res;
        },
        end(chunk) {
            if (chunk !== undefined && chunk !== null) {
                const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
                bodyBuffer = Buffer.concat([bodyBuffer, buf]);
            }
            ended = true;
            return res;
        },
        getHeaders() {
            return { ...headers };
        },
        getText() {
            return bodyBuffer.toString('utf8');
        },
        getJson() {
            return JSON.parse(bodyBuffer.toString('utf8'));
        },
        isEnded() {
            return ended;
        },
    };
    return res;
}

function createVercelPreParsedReq({
    method = 'GET',
    url = '/',
    headers = {},
    body = undefined,
    bodyGetter = null,
    readableEnded = true,
} = {}) {
    const req = {
        method,
        url,
        headers,
        readableEnded,
    };
    if (bodyGetter) {
        Object.defineProperty(req, 'body', {
            enumerable: true,
            configurable: true,
            get: bodyGetter,
        });
    } else if (body !== undefined) {
        req.body = body;
    }
    return req;
}

function createStreamingReq({ method = 'POST', url = '/', headers = {}, rawChunks = [] } = {}) {
    const chunks = rawChunks.map((c) => (Buffer.isBuffer(c) ? c : Buffer.from(String(c), 'utf8')));
    const req = Readable.from(chunks);
    req.method = method;
    req.url = url;
    req.headers = headers;
    return req;
}

async function withEnv(overrides, fn) {
    const keys = new Set([
        'X402_PAY_TO_ADDRESS',
        'X402_NETWORK',
        'X402_PUBLIC_BASE_URL',
        'X402_FACILITATOR_URL',
        'X402_TEST_BYPASS_TOKEN',
        'CDP_API_KEY_ID',
        'CDP_API_KEY_SECRET',
        'VERCEL_URL',
        ...Object.keys(overrides),
    ]);
    const snapshot = new Map();
    for (const k of keys) {
        snapshot.set(k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined);
    }
    try {
        for (const [k, v] of Object.entries(overrides)) {
            if (v === undefined || v === null) {
                delete process.env[k];
            } else {
                process.env[k] = String(v);
            }
        }
        return await fn();
    } finally {
        for (const [k, prev] of snapshot.entries()) {
            if (prev === undefined) {
                delete process.env[k];
            } else {
                process.env[k] = prev;
            }
        }
    }
}

function makeMockResp(data, status = 200) {
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: new Map(),
        json: async () => data,
        text: async () => (typeof data === 'string' ? data : JSON.stringify(data)),
    };
}

function makeEd25519KeyPair() {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privJwk = privateKey.export({ format: 'jwk' });
    const seed = Buffer.from(privJwk.d, 'base64url');
    const pubRaw = Buffer.from(privJwk.x, 'base64url');
    return {
        publicKey,
        cdp64Base64: Buffer.concat([seed, pubRaw]).toString('base64'),
    };
}

test('vercel.json routes all requests (/(.*)) to /api/index.js with maxDuration 30 and zero secrets', () => {
    const raw = readFileSync(join(REPO_ROOT, 'vercel.json'), 'utf8');
    const cfg = JSON.parse(raw);

    assert.equal(cfg.functions?.['api/index.js']?.maxDuration, 30);
    assert.ok(
        String(cfg.functions?.['api/index.js']?.includeFiles || '').includes('mcp_tool_schema.json'),
        'vercel.json must bundle actors/*/mcp_tool_schema.json into api/index.js'
    );
    assert.ok(Array.isArray(cfg.rewrites) && cfg.rewrites.length >= 1);
    assert.equal(cfg.rewrites[0].source, '/(.*)');
    assert.equal(cfg.rewrites[0].destination, '/api/index.js');

    assert.doesNotMatch(raw, /BEGIN (EC )?PRIVATE KEY/i);
    assert.doesNotMatch(raw, /0x[0-9a-fA-F]{40}/);
});

test('api/index.js default handler serves /health, /.well-known/x402.json, /api/sec-edgar (HTTP 402 Base USDC), and /mcp tools/list', async () => {
    await withEnv({
        X402_PAY_TO_ADDRESS: TEST_WALLET,
        X402_NETWORK: 'eip155:8453',
        X402_FACILITATOR_URL: PAYAI_FACILITATOR_URL,
        X402_PUBLIC_BASE_URL: undefined,
        CDP_API_KEY_ID: undefined,
        CDP_API_KEY_SECRET: undefined,
    }, async () => {
        // 1. GET /health
        const healthRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'GET',
                url: '/health',
                headers: { 'x-forwarded-host': 'x402-gateway.vercel.app' },
            }),
            healthRes
        );
        assert.equal(healthRes.isEnded(), true);
        assert.equal(healthRes.statusCode, 200);
        const health = healthRes.getJson();
        assert.equal(health.status, 'ok');
        assert.equal(health.network, 'eip155:8453');
        assert.equal(health.asset, BASE_USDC);
        assert.equal(health.payToConfigured, true);
        assert.equal(health.facilitatorUrl, PAYAI_FACILITATOR_URL);
        assert.equal(health.facilitatorAuthMode, 'unauthenticated');
        assert.equal(health.endpointsCount, 10);

        // 2. GET /.well-known/x402.json defaults baseUrl to https://<x-forwarded-host>
        const manifestRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'GET',
                url: '/.well-known/x402.json',
                headers: {
                    'x-forwarded-host': 'x402-gateway.vercel.app',
                    host: 'internal-runtime.vercel.internal',
                },
            }),
            manifestRes
        );
        assert.equal(manifestRes.statusCode, 200);
        const manifest = manifestRes.getJson();
        assert.equal(manifest.x402Version, 2);
        assert.equal(manifest.service.baseUrl, 'https://x402-gateway.vercel.app');
        assert.equal(manifest.service.mcpEndpoint, 'https://x402-gateway.vercel.app/mcp');
        assert.equal(manifest.payment.network, 'eip155:8453');
        assert.equal(manifest.payment.asset, BASE_USDC);
        assert.equal(manifest.payment.payTo, TEST_WALLET);
        assert.equal(manifest.payment.facilitatorUrl, PAYAI_FACILITATOR_URL);
        assert.equal(manifest.endpoints.length, 10);
        assert.equal(manifest.endpoints[0].url, 'https://x402-gateway.vercel.app/api/sec-edgar');

        // 2b. Falls back to https://<host> when x-forwarded-host is absent
        const hostFallbackRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'GET',
                url: '/.well-known/x402.json',
                headers: { host: 'fallback-host.vercel.app' },
            }),
            hostFallbackRes
        );
        assert.equal(hostFallbackRes.statusCode, 200);
        assert.equal(hostFallbackRes.getJson().service.baseUrl, 'https://fallback-host.vercel.app');

        // 3. POST /api/sec-edgar returns HTTP 402 with Base eip155:8453 USDC payTo
        const sec402Res = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'POST',
                url: '/api/sec-edgar',
                headers: {
                    'x-forwarded-host': 'x402-gateway.vercel.app',
                    'content-type': 'application/json',
                },
                body: { tickers: ['AAPL'] },
            }),
            sec402Res
        );
        assert.equal(sec402Res.statusCode, 402);
        const paymentRequiredHeader = sec402Res.getHeaders()['payment-required'];
        assert.ok(paymentRequiredHeader, 'PAYMENT-REQUIRED header must be present');
        const decodedReqHeader = decodeBase64Json(paymentRequiredHeader);
        const sec402Body = sec402Res.getJson();
        assert.equal(sec402Body.x402Version, 2);
        assert.equal(sec402Body.accepts[0].scheme, 'exact');
        assert.equal(sec402Body.accepts[0].network, 'eip155:8453');
        assert.equal(sec402Body.accepts[0].asset, BASE_USDC);
        assert.equal(sec402Body.accepts[0].payTo, TEST_WALLET);
        assert.equal(sec402Body.accepts[0].amount, '50000');
        assert.equal(sec402Body.accepts[0].maxTimeoutSeconds, 300);
        assert.deepEqual(sec402Body.accepts[0].extra, { name: 'USD Coin', version: '2' });
        assert.equal(sec402Body.accepts[0].maxAmountRequired, undefined);
        assert.equal(sec402Body.resource.url, 'https://x402-gateway.vercel.app/api/sec-edgar');
        assert.ok(sec402Body.extensions?.bazaar?.info?.input?.body?.tickers?.includes('AAPL'));
        assert.equal(decodedReqHeader.accepts[0].payTo, TEST_WALLET);
        assert.equal(decodedReqHeader.accepts[0].amount, '50000');

        // 4. POST /mcp tools/list works with Vercel pre-parsed object req.body
        const mcpPreParsedRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'POST',
                url: '/mcp',
                headers: {
                    'x-forwarded-host': 'x402-gateway.vercel.app',
                    'content-type': 'application/json',
                },
                body: { jsonrpc: '2.0', id: 42, method: 'tools/list' },
            }),
            mcpPreParsedRes
        );
        assert.equal(mcpPreParsedRes.statusCode, 200);
        const mcpPreParsed = mcpPreParsedRes.getJson();
        assert.equal(mcpPreParsed.jsonrpc, '2.0');
        assert.equal(mcpPreParsed.id, 42);
        assert.equal(mcpPreParsed.result.tools.length, 10);
        assert.equal(mcpPreParsed.result.tools[0].name, 'sec_edgar_filings_mcp');
        assert.equal(mcpPreParsed.result.tools[0].annotations.x402Network, 'eip155:8453');
        assert.equal(mcpPreParsed.result.tools[0].annotations.x402Asset, BASE_USDC);

        // 5. POST /mcp tools/list works with raw streaming req (no req.body)
        const mcpStreamRes = createMockRes();
        await vercelDefaultHandler(
            createStreamingReq({
                method: 'POST',
                url: '/mcp',
                headers: {
                    host: 'x402-gateway.vercel.app',
                    'content-type': 'application/json',
                },
                rawChunks: ['{"jsonrpc":"2.0",', '"id":99,"method":"tools/list"}'],
            }),
            mcpStreamRes
        );
        assert.equal(mcpStreamRes.statusCode, 200);
        const mcpStream = mcpStreamRes.getJson();
        assert.equal(mcpStream.id, 99);
        assert.equal(mcpStream.result.tools.length, 10);

        // 6. POST /mcp tools/list works with raw string & Buffer req.body and rejects malformed Vercel getter cleanly
        const mcpStringRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'POST',
                url: '/mcp',
                headers: { host: 'x402-gateway.vercel.app', 'content-type': 'text/plain' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/list' }),
            }),
            mcpStringRes
        );
        assert.equal(mcpStringRes.statusCode, 200);
        assert.equal(mcpStringRes.getJson().id, 7);

        const mcpBufRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'POST',
                url: '/mcp',
                headers: { host: 'x402-gateway.vercel.app', 'content-type': 'application/octet-stream' },
                body: Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'tools/list' }), 'utf8'),
            }),
            mcpBufRes
        );
        assert.equal(mcpBufRes.statusCode, 200);
        assert.equal(mcpBufRes.getJson().id, 8);

        const mcpBadJsonRes = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'POST',
                url: '/mcp',
                headers: { host: 'x402-gateway.vercel.app', 'content-type': 'application/json' },
                bodyGetter: () => {
                    throw new Error('Invalid JSON');
                },
            }),
            mcpBadJsonRes
        );
        assert.equal(mcpBadJsonRes.statusCode, 400);
        assert.equal(mcpBadJsonRes.getJson().error.code, -32700);
    });
});

test('api/index.js respects explicit X402_PUBLIC_BASE_URL when configured', async () => {
    await withEnv({
        X402_PAY_TO_ADDRESS: TEST_WALLET,
        X402_PUBLIC_BASE_URL: 'https://api.custom-domain.io/',
    }, async () => {
        const res = createMockRes();
        await vercelDefaultHandler(
            createVercelPreParsedReq({
                method: 'GET',
                url: '/.well-known/x402.json',
                headers: { 'x-forwarded-host': 'other.vercel.app' },
            }),
            res
        );
        assert.equal(res.statusCode, 200);
        assert.equal(res.getJson().service.baseUrl, 'https://api.custom-domain.io');
    });
});

test('api/index.js preserves PayAI mainnet facilitator (zero auth) and Coinbase CDP JWT facilitator settlement', async () => {
    // 1. PayAI mainnet facilitator (zero auth, even if no CDP keys or if explicit PayAI URL is set)
    const payAiCalls = [];
    const payAiHandler = createVercelHandler({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_NETWORK: 'eip155:8453',
                X402_FACILITATOR_URL: PAYAI_FACILITATOR_URL,
            },
        },
        facilitatorFetchImpl: async (url, init) => {
            payAiCalls.push({ url, headers: init.headers });
            if (url === `${PAYAI_FACILITATOR_URL}/verify`) {
                return makeMockResp({ isValid: true, payer: '0xPayAiBuyer000000000000000000000000000001' });
            }
            if (url === `${PAYAI_FACILITATOR_URL}/settle`) {
                return makeMockResp({
                    success: true,
                    transaction: '0xpayai_base_tx_001',
                    payer: '0xPayAiBuyer000000000000000000000000000001',
                });
            }
            return makeMockResp({}, 404);
        },
        handlers: {
            'sec-edgar': async (input) => ({
                summary: { tickers: input.tickers, filingsExtracted: 1 },
                markdown: '# SEC EDGAR AAPL',
            }),
            'ssl-recon': async () => ({ summary: { ok: true } }),
            'github-intel': async () => ({ summary: { ok: true } }),
        },
    });

    const signedPayment = encodeBase64Json({
        x402Version: 2,
        scheme: 'exact',
        network: 'eip155:8453',
        payload: {
            signature: '0xpayai_sig',
            authorization: { from: '0xPayAiBuyer000000000000000000000000000001', to: TEST_WALLET, value: '50000' },
        },
    });

    const payAiRes = createMockRes();
    await payAiHandler(
        createVercelPreParsedReq({
            method: 'POST',
            url: '/api/sec-edgar',
            headers: {
                'x-forwarded-host': 'x402.vercel.app',
                'content-type': 'application/json',
                'PAYMENT-SIGNATURE': signedPayment,
            },
            body: { tickers: ['AAPL'] },
        }),
        payAiRes
    );
    assert.equal(payAiRes.statusCode, 200);
    assert.equal(payAiCalls.length, 2);
    assert.equal(payAiCalls[0].url, `${PAYAI_FACILITATOR_URL}/verify`);
    assert.equal(payAiCalls[1].url, `${PAYAI_FACILITATOR_URL}/settle`);
    assert.equal(payAiCalls[0].headers.Authorization, undefined, 'PayAI /verify must use zero auth');
    assert.equal(payAiCalls[1].headers.Authorization, undefined, 'PayAI /settle must use zero auth');
    const payAiBody = payAiRes.getJson();
    assert.deepEqual(payAiBody.summary.tickers, ['AAPL']);
    assert.equal(payAiBody.x402Billing.transaction, '0xpayai_base_tx_001');
    assert.equal(payAiBody.x402Billing.verificationMode, 'facilitator_settled');

    // 2. Coinbase CDP JWT facilitator
    const ed = makeEd25519KeyPair();
    const cdpCalls = [];
    const cdpHandler = createVercelHandler({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_NETWORK: 'eip155:8453',
                CDP_API_KEY_ID: TEST_CDP_KEY_ID,
                CDP_API_KEY_SECRET: ed.cdp64Base64,
            },
        },
        facilitatorFetchImpl: async (url, init) => {
            cdpCalls.push({ url, headers: init.headers });
            if (url === `${CDP_FACILITATOR_URL}/verify`) {
                return makeMockResp({ isValid: true, payer: '0xCdpBuyer00000000000000000000000000000002' });
            }
            if (url === `${CDP_FACILITATOR_URL}/settle`) {
                return makeMockResp({
                    success: true,
                    transaction: '0xcdp_base_tx_002',
                    payer: '0xCdpBuyer00000000000000000000000000000002',
                });
            }
            return makeMockResp({}, 404);
        },
        handlers: {
            'sec-edgar': async (input) => ({
                summary: { tickers: input.tickers, filingsExtracted: 1 },
                markdown: '# SEC EDGAR MSFT',
            }),
            'ssl-recon': async () => ({ summary: { ok: true } }),
            'github-intel': async () => ({ summary: { ok: true } }),
        },
    });

    const cdpHealthRes = createMockRes();
    await cdpHandler(
        createVercelPreParsedReq({ method: 'GET', url: '/health', headers: { host: 'cdp.vercel.app' } }),
        cdpHealthRes
    );
    assert.equal(cdpHealthRes.statusCode, 200);
    assert.ok(!cdpHealthRes.getText().includes(ed.cdp64Base64), '/health must never leak CDP_API_KEY_SECRET');
    assert.equal(cdpHealthRes.getJson().facilitatorAuthMode, 'cdp_jwt');
    assert.equal(cdpHealthRes.getJson().facilitatorUrl, CDP_FACILITATOR_URL);

    const cdpPaidRes = createMockRes();
    await cdpHandler(
        createStreamingReq({
            method: 'POST',
            url: '/mcp',
            headers: {
                'x-forwarded-host': 'cdp.vercel.app',
                'content-type': 'application/json',
                'payment-signature': signedPayment,
            },
            rawChunks: [
                JSON.stringify({
                    jsonrpc: '2.0',
                    id: 11,
                    method: 'tools/call',
                    params: { name: 'sec_edgar_filings_mcp', arguments: { tickers: ['MSFT'] } },
                }),
            ],
        }),
        cdpPaidRes
    );
    assert.equal(cdpPaidRes.statusCode, 200);
    assert.equal(cdpCalls.length, 2);
    assert.ok(cdpCalls[0].headers.Authorization?.startsWith('Bearer '));
    assert.ok(cdpCalls[1].headers.Authorization?.startsWith('Bearer '));
    const vJwt = verifyCdpJwt(cdpCalls[0].headers.Authorization.slice('Bearer '.length), ed.publicKey);
    const sJwt = verifyCdpJwt(cdpCalls[1].headers.Authorization.slice('Bearer '.length), ed.publicKey);
    assert.equal(vJwt.valid, true);
    assert.equal(sJwt.valid, true);
    assert.deepEqual(vJwt.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/verify']);
    assert.deepEqual(sJwt.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/settle']);
    assert.equal(cdpPaidRes.getJson().result.x402Billing.transaction, '0xcdp_base_tx_002');
});

test('api/index.js works end-to-end when mounted on a standard Node http.Server', async () => {
    const handler = createVercelHandler({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_NETWORK: 'eip155:8453',
                X402_FACILITATOR_URL: PAYAI_FACILITATOR_URL,
            },
        },
    });
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        const optRes = await fetch(`${baseUrl}/api/sec-edgar`, { method: 'OPTIONS' });
        assert.equal(optRes.status, 204);
        assert.equal(optRes.headers.get('access-control-allow-origin'), '*');

        const mcpRes = await fetch(`${baseUrl}/mcp`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Forwarded-Host': 'edge-proxy.vercel.app',
            },
            body: JSON.stringify({ jsonrpc: '2.0', id: 'http-1', method: 'tools/list' }),
        });
        assert.equal(mcpRes.status, 200);
        const mcpBody = await mcpRes.json();
        assert.equal(mcpBody.id, 'http-1');
        assert.equal(mcpBody.result.tools.length, 10);

        const secRes = await fetch(`${baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Forwarded-Host': 'edge-proxy.vercel.app',
            },
            body: JSON.stringify({ tickers: ['AAPL'] }),
        });
        assert.equal(secRes.status, 402);
        const secBody = await secRes.json();
        assert.equal(secBody.resource.url, 'https://edge-proxy.vercel.app/api/sec-edgar');
        assert.equal(secBody.accepts[0].payTo, TEST_WALLET);
        assert.equal(secBody.accepts[0].amount, '50000');
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});
