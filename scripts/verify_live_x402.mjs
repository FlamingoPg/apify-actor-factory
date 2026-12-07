#!/usr/bin/env node
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { NETWORK_CONFIGS, PLACEHOLDER_PAY_TO } from '../src/x402_gateway/config.js';
import { CANONICAL_X402_V2_ACCEPT_KEYS, decodeBase64Json } from '../src/x402_gateway/middleware.js';

export const BASE_MAINNET_NETWORK = 'eip155:8453';
export const BASE_MAINNET_USDC = NETWORK_CONFIGS[BASE_MAINNET_NETWORK].asset;

export const EXPECTED_ENDPOINTS = [
    { path: '/api/sec-edgar', amountAtomic: '50000', priceUsd: '0.05', sampleBody: { tickers: ['AAPL'] } },
    { path: '/api/ssl-recon', amountAtomic: '30000', priceUsd: '0.03', sampleBody: { domains: ['iana.org'] } },
    { path: '/api/github-intel', amountAtomic: '40000', priceUsd: '0.04', sampleBody: { repos: ['apify/crawlee'] } },
    { path: '/api/dns-email-security', amountAtomic: '20000', priceUsd: '0.02', sampleBody: { domains: ['cloudflare.com'] } },
    { path: '/api/pkg-supply-chain', amountAtomic: '30000', priceUsd: '0.03', sampleBody: { packages: [{ ecosystem: 'npm', name: 'lodash' }] } },
    { path: '/api/entity-compliance', amountAtomic: '50000', priceUsd: '0.05', sampleBody: { query: 'Apple Inc.' } },
    { path: '/api/defi-protocol-risk', amountAtomic: '40000', priceUsd: '0.04', sampleBody: { protocol: 'aave' } },
    { path: '/api/arxiv-openalex-intel', amountAtomic: '40000', priceUsd: '0.04', sampleBody: { query: 'retrieval augmented generation' } },
    { path: '/api/us-macro-treasury', amountAtomic: '30000', priceUsd: '0.03', sampleBody: { country: 'USA' } },
    { path: '/api/webpage-markdown', amountAtomic: '20000', priceUsd: '0.02', sampleBody: { url: 'https://example.com' } },
];

function isValidNonPlaceholderEvmAddress(addr) {
    if (typeof addr !== 'string') return false;
    const trimmed = addr.trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) return false;
    if (trimmed.toLowerCase() === PLACEHOLDER_PAY_TO.toLowerCase()) return false;
    if (trimmed.toLowerCase() === '0x0000000000000000000000000000000000000000') return false;
    return true;
}

export function parseCliArgs(argv = process.argv.slice(2)) {
    let url = null;
    let timeoutMs = 15000;
    let requireCdpAuth = false;
    let jsonOutput = false;

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--url' && argv[i + 1]) {
            url = argv[i + 1];
            i += 1;
        } else if (arg.startsWith('--url=')) {
            url = arg.slice('--url='.length);
        } else if (arg === '--timeout-ms' && argv[i + 1]) {
            timeoutMs = Number.parseInt(argv[i + 1], 10) || 15000;
            i += 1;
        } else if (arg.startsWith('--timeout-ms=')) {
            timeoutMs = Number.parseInt(arg.slice('--timeout-ms='.length), 10) || 15000;
        } else if (arg === '--require-cdp-auth') {
            requireCdpAuth = true;
        } else if (arg === '--json') {
            jsonOutput = true;
        } else if (!arg.startsWith('-') && !url) {
            url = arg;
        }
    }

    return { url, timeoutMs, requireCdpAuth, jsonOutput };
}

async function fetchWithTimeout(fetchImpl, url, init = {}, timeoutMs = 15000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        return await fetchImpl(url, { ...init, signal: controller.signal });
    } finally {
        clearTimeout(timer);
    }
}

export async function verifyLiveX402Deployment({
    baseUrl,
    fetchImpl = fetch,
    timeoutMs = 15000,
    requireCdpAuth = false,
} = {}) {
    if (!baseUrl) {
        throw new Error('Missing --url <https://your-service.onrender.com>');
    }

    let normalizedBase;
    try {
        const parsed = new URL(baseUrl);
        normalizedBase = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
    } catch {
        throw new Error(`Invalid URL: "${baseUrl}"`);
    }

    const checks = [];
    const warnings = [];
    const addCheck = (name, ok, detail) => {
        checks.push({ name, status: ok ? 'PASS' : 'FAIL', detail });
    };

    // 1. Probe GET /health
    let healthBody = null;
    try {
        const healthRes = await fetchWithTimeout(fetchImpl, `${normalizedBase}/health`, { method: 'GET' }, timeoutMs);
        healthBody = await healthRes.json().catch(() => null);
        const rawHealthText = JSON.stringify(healthBody || {});
        const leaksSecret = /cdpApiKeySecret|cdpCredentials|BEGIN (EC )?PRIVATE KEY/i.test(rawHealthText);

        const healthOk = healthRes.status === 200
            && healthBody?.status === 'ok'
            && healthBody?.network === BASE_MAINNET_NETWORK
            && healthBody?.asset === BASE_MAINNET_USDC
            && healthBody?.payToConfigured === true
            && healthBody?.endpointsCount === EXPECTED_ENDPOINTS.length
            && ['cdp_jwt', 'unauthenticated'].includes(healthBody?.facilitatorAuthMode)
            && (!requireCdpAuth || healthBody?.facilitatorAuthMode === 'cdp_jwt')
            && !leaksSecret;

        addCheck(
            'GET /health',
            healthOk,
            healthOk
                ? `HTTP 200, network=${healthBody.network}, endpoints=${healthBody.endpointsCount}, auth=${healthBody.facilitatorAuthMode}, payToConfigured=true`
                : `status=${healthRes.status}, network=${healthBody?.network}, asset=${healthBody?.asset}, endpoints=${healthBody?.endpointsCount}, payToConfigured=${healthBody?.payToConfigured}, auth=${healthBody?.facilitatorAuthMode}${leaksSecret ? ', SECRET_LEAK!' : ''}`
        );

        if (healthBody?.facilitatorAuthMode === 'unauthenticated') {
            warnings.push(
                'facilitatorAuthMode is "unauthenticated". Configure CDP_API_KEY_ID and CDP_API_KEY_SECRET for Coinbase CDP Base Mainnet settlement & automatic Bazaar indexing.'
            );
        }
    } catch (err) {
        addCheck('GET /health', false, `Request failed: ${err.message}`);
    }

    // 2. Probe GET /.well-known/x402.json
    let manifestPayTo = null;
    try {
        const manifestRes = await fetchWithTimeout(
            fetchImpl,
            `${normalizedBase}/.well-known/x402.json`,
            { method: 'GET' },
            timeoutMs
        );
        const manifest = await manifestRes.json().catch(() => null);
        manifestPayTo = manifest?.payment?.payTo || null;

        const endpointPaths = new Set((manifest?.endpoints || []).map((ep) => ep.path));
        const hasAllEndpoints = endpointPaths.size === EXPECTED_ENDPOINTS.length
            && EXPECTED_ENDPOINTS.every((exp) => endpointPaths.has(exp.path));
        const walletValid = isValidNonPlaceholderEvmAddress(manifestPayTo);

        const manifestOk = manifestRes.status === 200
            && manifest?.x402Version === 2
            && manifest?.payment?.network === BASE_MAINNET_NETWORK
            && manifest?.payment?.asset === BASE_MAINNET_USDC
            && walletValid
            && manifest?.discovery?.bazaarCompatible === true
            && hasAllEndpoints;

        addCheck(
            'GET /.well-known/x402.json',
            manifestOk,
            manifestOk
                ? `HTTP 200, Base Mainnet USDC, payTo=${manifestPayTo}, endpoints=${endpointPaths.size}, bazaarCompatible=true`
                : `status=${manifestRes.status}, network=${manifest?.payment?.network}, asset=${manifest?.payment?.asset}, payTo=${manifestPayTo} (valid=${walletValid}), bazaar=${manifest?.discovery?.bazaarCompatible}, endpoints=${endpointPaths.size}`
        );
    } catch (err) {
        addCheck('GET /.well-known/x402.json', false, `Request failed: ${err.message}`);
    }

    // 3. Probe all 10 paid endpoints for authentic HTTP 402 + Base USDC + Bazaar metadata
    for (const exp of EXPECTED_ENDPOINTS) {
        try {
            const res = await fetchWithTimeout(
                fetchImpl,
                `${normalizedBase}${exp.path}`,
                {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                    body: JSON.stringify(exp.sampleBody),
                },
                timeoutMs
            );

            const body = await res.json().catch(() => null);
            const headerRaw = res.headers?.get?.('payment-required') || null;
            const decodedHeader = decodeBase64Json(headerRaw);
            const accept = body?.accepts?.[0] || null;
            const headerAccept = decodedHeader?.accepts?.[0] || null;

            const walletValid = isValidNonPlaceholderEvmAddress(accept?.payTo);
            const matchesManifestWallet = !manifestPayTo
                || (accept?.payTo && accept.payTo.toLowerCase() === manifestPayTo.toLowerCase());
            const acceptKeys = accept ? Object.keys(accept) : [];
            const extraKeys = accept?.extra ? Object.keys(accept.extra) : [];
            const acceptStrictlyCanonical = Boolean(
                accept
                && acceptKeys.every((k) => CANONICAL_X402_V2_ACCEPT_KEYS.includes(k))
                && extraKeys.every((k) => k === 'name' || k === 'version')
                && accept.extra?.name === 'USD Coin'
                && accept.extra?.version === '2'
            );
            const bazaarInput = body?.extensions?.bazaar?.info?.input || null;
            const headerBazaarInput = decodedHeader?.extensions?.bazaar?.info?.input || null;
            const bazaarValid = Boolean(
                bazaarInput
                && bazaarInput.type === 'http'
                && bazaarInput.body
                && typeof bazaarInput.body === 'object'
                && Object.keys(bazaarInput.body).length > 0
                && headerBazaarInput?.body
                && Object.keys(headerBazaarInput.body).length > 0
            );
            const headerMatches = Boolean(
                headerAccept
                && headerAccept.network === BASE_MAINNET_NETWORK
                && headerAccept.asset === BASE_MAINNET_USDC
                && headerAccept.amount === exp.amountAtomic
                && headerAccept.maxAmountRequired === undefined
            );

            const ok = res.status === 402
                && accept?.scheme === 'exact'
                && accept?.network === BASE_MAINNET_NETWORK
                && accept?.asset === BASE_MAINNET_USDC
                && accept?.amount === exp.amountAtomic
                && acceptStrictlyCanonical
                && walletValid
                && matchesManifestWallet
                && bazaarValid
                && headerMatches;

            addCheck(
                `POST ${exp.path}`,
                ok,
                ok
                    ? `HTTP 402, $${exp.priceUsd} USDC (${exp.amountAtomic}), canonical v2 accepts[0], payTo=${accept.payTo}, extensions.bazaar.info.input=OK`
                    : `status=${res.status}, network=${accept?.network}, asset=${accept?.asset}, amount=${accept?.amount}, canonical=${acceptStrictlyCanonical}, payTo=${accept?.payTo} (valid=${walletValid}), bazaar=${bazaarValid}, headerOk=${headerMatches}`
            );
        } catch (err) {
            addCheck(`POST ${exp.path}`, false, `Request failed: ${err.message}`);
        }
    }

    const passedCount = checks.filter((c) => c.status === 'PASS').length;
    const failedCount = checks.length - passedCount;

    return {
        ok: failedCount === 0,
        baseUrl: normalizedBase,
        expectedNetwork: BASE_MAINNET_NETWORK,
        expectedAsset: BASE_MAINNET_USDC,
        facilitatorAuthMode: healthBody?.facilitatorAuthMode || 'unknown',
        payTo: manifestPayTo,
        passedCount,
        failedCount,
        totalChecks: checks.length,
        warnings,
        checks,
    };
}

async function main() {
    const args = parseCliArgs(process.argv.slice(2));
    if (!args.url) {
        console.error('Usage: node scripts/verify_live_x402.mjs --url https://your-service.onrender.com [--require-cdp-auth] [--json]');
        process.exit(1);
    }

    const report = await verifyLiveX402Deployment({
        baseUrl: args.url,
        timeoutMs: args.timeoutMs,
        requireCdpAuth: args.requireCdpAuth,
    });

    if (args.jsonOutput) {
        console.log(JSON.stringify(report, null, 2));
    } else {
        console.log(`\n=== Live x402 Gateway Verification: ${report.baseUrl} ===`);
        console.table(report.checks);
        for (const w of report.warnings) {
            console.warn(`[WARN] ${w}`);
        }
        console.log(
            `\nResult: ${report.ok ? 'PASS' : 'FAIL'} (${report.passedCount}/${report.totalChecks} checks passed, authMode=${report.facilitatorAuthMode}, payTo=${report.payTo || 'n/a'})`
        );
    }

    if (!report.ok) {
        process.exit(1);
    }
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    main().catch((err) => {
        console.error(`[FAIL] ${err.message}`);
        process.exit(1);
    });
}
