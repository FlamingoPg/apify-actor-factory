import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
    CDP_FACILITATOR_URL,
    buildCdpAuthHeaders,
    generateCdpJwt,
    parseCdpPrivateKey,
    verifyCdpJwt,
} from '../src/x402_gateway/cdp_auth.js';
import { REPO_ROOT, loadGatewayConfig } from '../src/x402_gateway/config.js';
import { encodeBase64Json } from '../src/x402_gateway/middleware.js';
import { createX402GatewayServer } from '../src/x402_gateway/server.js';
import { verifyLiveX402Deployment } from '../scripts/verify_live_x402.mjs';

const TEST_WALLET = '0x111122223333444455556666777788889999AaBb';
const TEST_CDP_KEY_ID = 'organizations/org-test-123/apiKeys/key-test-456';

function makeEcTestKeyPair() {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    return {
        privateKey,
        publicKey,
        pkcs8Pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
        sec1Pem: privateKey.export({ format: 'pem', type: 'sec1' }),
        publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
    };
}

function makeEd25519TestKeyPair() {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const privJwk = privateKey.export({ format: 'jwk' });
    const seed = Buffer.from(privJwk.d, 'base64url');
    const pubRaw = Buffer.from(privJwk.x, 'base64url');
    assert.equal(seed.length, 32);
    assert.equal(pubRaw.length, 32);
    const cdp64Base64 = Buffer.concat([seed, pubRaw]).toString('base64');
    return {
        privateKey,
        publicKey,
        cdp64Base64,
        seed32Base64: seed.toString('base64'),
        pkcs8Pem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
        publicPem: publicKey.export({ format: 'pem', type: 'spki' }),
    };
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

test('cdp_auth generates and cryptographically verifies ES256 JWTs for PKCS#8, SEC1, and escaped-newline PEM keys', () => {
    const ec = makeEcTestKeyPair();
    const fixedNow = 1796500000;
    const escapedSec1Pem = ec.sec1Pem.replace(/\n/g, '\\n');

    for (const [label, secret] of [
        ['PKCS#8 PEM', ec.pkcs8Pem],
        ['SEC1 EC PEM', ec.sec1Pem],
        ['Escaped-newline SEC1 PEM', escapedSec1Pem],
    ]) {
        const token = generateCdpJwt({
            apiKeyId: TEST_CDP_KEY_ID,
            apiKeySecret: secret,
            requestMethod: 'POST',
            requestHost: 'api.cdp.coinbase.com',
            requestPath: '/platform/v2/x402/verify',
            expiresIn: 120,
            nowSeconds: fixedNow,
        });

        const parts = token.split('.');
        assert.equal(parts.length, 3, `${label}: JWT must have 3 dot-separated segments`);

        const sigBytes = Buffer.from(parts[2], 'base64url');
        assert.equal(sigBytes.length, 64, `${label}: ES256 IEEE P1363 signature must be 64 bytes`);

        // Independent raw node:crypto verification
        const rawVerified = cryptoVerify(
            'sha256',
            Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
            { key: ec.publicKey, dsaEncoding: 'ieee-p1363' },
            sigBytes
        );
        assert.equal(rawVerified, true, `${label}: raw node:crypto ES256 verify must succeed`);

        // Helper verification + claims check
        const checked = verifyCdpJwt(token, ec.publicPem, { nowSeconds: fixedNow + 10 });
        assert.equal(checked.valid, true, `${label}: verifyCdpJwt must pass`);
        assert.equal(checked.header.alg, 'ES256');
        assert.equal(checked.header.typ, 'JWT');
        assert.equal(checked.header.kid, TEST_CDP_KEY_ID);
        assert.match(checked.header.nonce, /^[0-9a-f]{32}$/);
        assert.equal(checked.payload.iss, 'cdp');
        assert.equal(checked.payload.sub, TEST_CDP_KEY_ID);
        assert.equal(checked.payload.iat, fixedNow);
        assert.equal(checked.payload.nbf, fixedNow);
        assert.equal(checked.payload.exp, fixedNow + 120);
        assert.deepEqual(checked.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/verify']);

        // Tampered payload must fail verification
        const tamperedPayload = Buffer.from(JSON.stringify({ ...checked.payload, sub: 'evil' })).toString('base64url');
        const tamperedCheck = verifyCdpJwt(`${parts[0]}.${tamperedPayload}.${parts[2]}`, ec.publicPem, { nowSeconds: fixedNow + 10 });
        assert.equal(tamperedCheck.valid, false);
    }
});

test('cdp_auth generates and cryptographically verifies Ed25519 (EdDSA) JWTs for 64-byte base64, 32-byte seed, and PEM keys', () => {
    const ed = makeEd25519TestKeyPair();
    const fixedNow = 1796500100;

    for (const [label, secret] of [
        ['CDP 64-byte base64', ed.cdp64Base64],
        ['32-byte base64 seed', ed.seed32Base64],
        ['PKCS#8 Ed25519 PEM', ed.pkcs8Pem],
    ]) {
        const headers = buildCdpAuthHeaders({
            apiKeyId: TEST_CDP_KEY_ID,
            apiKeySecret: secret,
            targetUrl: `${CDP_FACILITATOR_URL}/settle`,
            method: 'POST',
            expiresIn: 120,
            nowSeconds: fixedNow,
        });

        assert.ok(headers.Authorization.startsWith('Bearer '), `${label}: must return Bearer Authorization header`);
        const token = headers.Authorization.slice('Bearer '.length);
        const parts = token.split('.');
        assert.equal(parts.length, 3);

        const sigBytes = Buffer.from(parts[2], 'base64url');
        assert.equal(sigBytes.length, 64, `${label}: Ed25519 signature must be 64 bytes`);

        // Independent raw node:crypto verification
        const rawVerified = cryptoVerify(
            null,
            Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
            ed.publicKey,
            sigBytes
        );
        assert.equal(rawVerified, true, `${label}: raw node:crypto Ed25519 verify must succeed`);

        // Helper verification + claims check
        const checked = verifyCdpJwt(token, ed.publicKey, { nowSeconds: fixedNow + 5 });
        assert.equal(checked.valid, true, `${label}: verifyCdpJwt must pass`);
        assert.equal(checked.header.alg, 'EdDSA');
        assert.equal(checked.header.typ, 'JWT');
        assert.equal(checked.header.kid, TEST_CDP_KEY_ID);
        assert.match(checked.header.nonce, /^[0-9a-f]{32}$/);
        assert.equal(checked.payload.iss, 'cdp');
        assert.equal(checked.payload.sub, TEST_CDP_KEY_ID);
        assert.deepEqual(checked.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/settle']);

        // Expired token must fail verification
        const expired = verifyCdpJwt(token, ed.publicKey, { nowSeconds: fixedNow + 121 });
        assert.equal(expired.valid, false);
        assert.match(expired.error, /expired/i);
    }
});

test('cdp_auth rejects malformed secrets cleanly', () => {
    assert.throws(() => parseCdpPrivateKey(''), /required/i);
    assert.throws(() => parseCdpPrivateKey('not-a-valid-key!@#$'), /Invalid CDP_API_KEY_SECRET/i);
    assert.throws(() => parseCdpPrivateKey(Buffer.alloc(16, 1).toString('base64')), /decoded 16 bytes/i);
});

test('Gateway automatically signs /verify and /settle with distinct CDP JWTs and reports facilitatorAuthMode in /health without leaking secrets', async () => {
    const ed = makeEd25519TestKeyPair();
    const capturedCalls = [];

    const mockCdpFetch = async (url, init) => {
        capturedCalls.push({ url, method: init.method, headers: init.headers });
        if (url.endsWith('/verify')) {
            return makeMockResp({ isValid: true, payer: '0xBaseBuyer0000000000000000000000000000001' });
        }
        if (url.endsWith('/settle')) {
            return makeMockResp({
                success: true,
                transaction: '0xcdp_settled_tx_abc123',
                payer: '0xBaseBuyer0000000000000000000000000000001',
            });
        }
        return makeMockResp({}, 404);
    };

    const { server, config } = createX402GatewayServer({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_NETWORK: 'eip155:8453',
                CDP_API_KEY_ID: TEST_CDP_KEY_ID,
                CDP_API_KEY_SECRET: ed.cdp64Base64,
            },
        },
        facilitatorFetchImpl: mockCdpFetch,
        handlers: {
            'sec-edgar': async () => ({ summary: { ok: true } }),
            'ssl-recon': async () => ({ summary: { ok: true } }),
            'github-intel': async () => ({ summary: { ok: true } }),
        },
    });

    // Ensure JSON.stringify(config) cannot leak secrets
    const serializedConfig = JSON.stringify(config);
    assert.ok(!serializedConfig.includes(ed.cdp64Base64), 'CDP_API_KEY_SECRET must never appear in serialized config');
    assert.equal(config.facilitatorUrl, CDP_FACILITATOR_URL);
    assert.equal(config.facilitatorAuthMode, 'cdp_jwt');

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // 1. Check /health reports facilitatorAuthMode + network and never leaks secrets
        const healthRes = await fetch(`${baseUrl}/health`);
        assert.equal(healthRes.status, 200);
        const healthText = await healthRes.text();
        assert.ok(!healthText.includes(ed.cdp64Base64), '/health must never leak CDP_API_KEY_SECRET');
        assert.ok(!healthText.includes(TEST_CDP_KEY_ID), '/health must never leak CDP_API_KEY_ID');
        const health = JSON.parse(healthText);
        assert.equal(health.facilitatorAuthMode, 'cdp_jwt');
        assert.equal(health.network, 'eip155:8453');
        assert.equal(health.payToConfigured, true);

        // 2. Paid request sends distinct valid Bearer JWTs to /verify and /settle
        const paymentSig = encodeBase64Json({
            x402Version: 2,
            scheme: 'exact',
            network: 'eip155:8453',
            payload: {
                signature: '0x1234',
                authorization: { from: '0xBaseBuyer0000000000000000000000000000001', to: TEST_WALLET, value: '30000' },
            },
        });

        const paidRes = await fetch(`${baseUrl}/api/ssl-recon`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': paymentSig },
            body: JSON.stringify({ domains: ['iana.org'] }),
        });
        assert.equal(paidRes.status, 200);
        assert.equal(capturedCalls.length, 2);

        const verifyAuth = capturedCalls[0].headers.Authorization;
        const settleAuth = capturedCalls[1].headers.Authorization;
        assert.ok(verifyAuth?.startsWith('Bearer '), '/verify must include Bearer JWT');
        assert.ok(settleAuth?.startsWith('Bearer '), '/settle must include Bearer JWT');

        const verifyJwt = verifyCdpJwt(verifyAuth.slice('Bearer '.length), ed.publicKey);
        const settleJwt = verifyCdpJwt(settleAuth.slice('Bearer '.length), ed.publicKey);
        assert.equal(verifyJwt.valid, true);
        assert.equal(settleJwt.valid, true);
        assert.deepEqual(verifyJwt.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/verify']);
        assert.deepEqual(settleJwt.payload.uris, ['POST api.cdp.coinbase.com/platform/v2/x402/settle']);
        assert.notEqual(verifyJwt.header.nonce, settleJwt.header.nonce, '/verify and /settle must use fresh unique nonces');

        // 3. verifyLiveX402Deployment passes with --require-cdp-auth against this server
        const liveReport = await verifyLiveX402Deployment({ baseUrl, requireCdpAuth: true });
        assert.equal(liveReport.ok, true, `Expected live check PASS: ${JSON.stringify(liveReport.checks)}`);
        assert.equal(liveReport.passedCount, 12);
        assert.equal(liveReport.facilitatorAuthMode, 'cdp_jwt');
        assert.equal(liveReport.warnings.length, 0);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('Gateway stays backward compatible when CDP keys are absent (unauthenticated mode + /health check)', async () => {
    const cfg = loadGatewayConfig({ env: { X402_PAY_TO_ADDRESS: TEST_WALLET } });
    assert.equal(cfg.facilitatorAuthMode, 'unauthenticated');
    assert.equal(cfg.facilitatorUrl, 'https://x402.org/facilitator');

    let capturedAuthHeader = 'UNSET';
    const { server } = createX402GatewayServer({
        configOptions: {
            env: {
                X402_PAY_TO_ADDRESS: TEST_WALLET,
                X402_FACILITATOR_URL: 'https://x402.org/facilitator',
            },
        },
        facilitatorFetchImpl: async (url, init) => {
            capturedAuthHeader = init.headers.Authorization;
            if (url.endsWith('/verify')) return makeMockResp({ isValid: true });
            return makeMockResp({ success: true, transaction: '0xunauth_tx' });
        },
        handlers: {
            'sec-edgar': async () => ({ ok: true }),
            'ssl-recon': async () => ({ ok: true }),
            'github-intel': async () => ({ ok: true }),
        },
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;
    try {
        const health = await (await fetch(`${baseUrl}/health`)).json();
        assert.equal(health.facilitatorAuthMode, 'unauthenticated');
        assert.equal(health.network, 'eip155:8453');

        const paymentSig = encodeBase64Json({
            x402Version: 2,
            scheme: 'exact',
            network: 'eip155:8453',
            payload: { signature: '0xabc' },
        });
        const res = await fetch(`${baseUrl}/api/sec-edgar`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': paymentSig },
            body: JSON.stringify({}),
        });
        assert.equal(res.status, 200);
        assert.equal(capturedAuthHeader, undefined, 'Unauthenticated mode must not attach Authorization header');
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('verifyLiveX402Deployment fails when server is misconfigured with placeholder wallet', async () => {
    const { server } = createX402GatewayServer({
        configOptions: { env: { X402_NETWORK: 'eip155:8453' } },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;
    try {
        const report = await verifyLiveX402Deployment({ baseUrl });
        assert.equal(report.ok, false);
        assert.equal(report.failedCount, 12);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }
});

test('render.yaml defines 1-click Free Tier Docker blueprint with safe sync: false secrets', () => {
    const raw = readFileSync(join(REPO_ROOT, 'render.yaml'), 'utf8');

    assert.match(raw, /type:\s*web/);
    assert.match(raw, /runtime:\s*docker/);
    assert.match(raw, /dockerfilePath:\s*\.\/Dockerfile\.x402/);
    assert.match(raw, /plan:\s*free/);
    assert.match(raw, /healthCheckPath:\s*\/health/);

    assert.match(raw, /key:\s*PORT\s*\n\s*value:\s*"?4020"?/);
    assert.match(raw, /key:\s*X402_NETWORK\s*\n\s*value:\s*"?eip155:8453"?/);
    assert.match(raw, /key:\s*X402_FACILITATOR_URL\s*\n\s*value:\s*"?https:\/\/api\.cdp\.coinbase\.com\/platform\/v2\/x402"?/);

    for (const secretKey of [
        'X402_PAY_TO_ADDRESS',
        'X402_PUBLIC_BASE_URL',
        'CDP_API_KEY_ID',
        'CDP_API_KEY_SECRET',
    ]) {
        const pattern = new RegExp(`key:\\s*${secretKey}\\s*\\n\\s*sync:\\s*false`);
        assert.match(raw, pattern, `render.yaml must mark ${secretKey} as sync: false (never hardcoded)`);
    }

    assert.doesNotMatch(raw, /BEGIN (EC )?PRIVATE KEY/i);
    assert.doesNotMatch(raw, /0x[0-9a-fA-F]{40}/);
});

test('fly.toml provides minimal backup cloud deployment config pointing to Dockerfile.x402', () => {
    const raw = readFileSync(join(REPO_ROOT, 'fly.toml'), 'utf8');
    assert.match(raw, /dockerfile\s*=\s*"Dockerfile\.x402"/);
    assert.match(raw, /internal_port\s*=\s*4020/);
    assert.match(raw, /X402_NETWORK\s*=\s*"eip155:8453"/);
    assert.match(raw, /X402_FACILITATOR_URL\s*=\s*"https:\/\/api\.cdp\.coinbase\.com\/platform\/v2\/x402"/);
    assert.match(raw, /path\s*=\s*"\/health"/);
});
