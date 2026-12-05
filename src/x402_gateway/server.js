import http from 'node:http';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { runSecEdgarExtraction } from '../../actors/sec-edgar-filings-mcp/src/core.js';
import { runSslCtRecon } from '../../actors/ssl-ct-subdomain-recon-mcp/src/core.js';
import { runGithubOssIntel } from '../../actors/github-bounty-oss-intel-mcp/src/core.js';

import { loadGatewayConfig } from './config.js';
import { buildDiscoveryManifest } from './discovery.js';
import { verifyAndSettlePayment } from './middleware.js';

const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-PAYMENT, PAYMENT-SIGNATURE',
    'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-402-Version',
};

function sendJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload, null, 2);
    res.writeHead(status, {
        ...CORS_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        ...extraHeaders,
    });
    res.end(body);
}

async function readJsonBody(req, maxBytes = 256 * 1024) {
    return new Promise((resolvePromise, rejectPromise) => {
        const chunks = [];
        let total = 0;
        req.on('data', (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
                rejectPromise(new Error('Request payload too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8').trim();
            if (!raw) {
                resolvePromise({});
                return;
            }
            try {
                resolvePromise(JSON.parse(raw));
            } catch {
                rejectPromise(new Error('Invalid JSON request body'));
            }
        });
        req.on('error', rejectPromise);
    });
}

function parseQueryParamsForEndpoint(endpointId, searchParams) {
    const out = {};
    const splitCsv = (key) => {
        const raw = searchParams.get(key);
        return raw ? raw.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
    };
    const parseBool = (key) => {
        const raw = searchParams.get(key);
        if (raw === null) return undefined;
        return raw === 'true' || raw === '1';
    };
    const parseIntParam = (key) => {
        const raw = searchParams.get(key);
        if (raw === null) return undefined;
        const n = Number.parseInt(raw, 10);
        return Number.isFinite(n) ? n : undefined;
    };

    if (endpointId === 'sec-edgar') {
        const tickers = splitCsv('tickers');
        if (tickers) out.tickers = tickers;
        const formTypes = splitCsv('formTypes');
        if (formTypes) out.formTypes = formTypes;
        const maxFilings = parseIntParam('maxFilingsPerTicker');
        if (maxFilings !== undefined) out.maxFilingsPerTicker = maxFilings;
        const includeFacts = parseBool('includeFactsSummary');
        if (includeFacts !== undefined) out.includeFactsSummary = includeFacts;
        const parseF4 = parseBool('parseForm4Details');
        if (parseF4 !== undefined) out.parseForm4Details = parseF4;
    } else if (endpointId === 'ssl-recon') {
        const domains = splitCsv('domains');
        if (domains) out.domains = domains;
        const includeExpired = parseBool('includeExpired');
        if (includeExpired !== undefined) out.includeExpired = includeExpired;
        const expiryWarningDays = parseIntParam('expiryWarningDays');
        if (expiryWarningDays !== undefined) out.expiryWarningDays = expiryWarningDays;
        const includeRdap = parseBool('includeRdap');
        if (includeRdap !== undefined) out.includeRdap = includeRdap;
        const maxSubdomains = parseIntParam('maxSubdomains');
        if (maxSubdomains !== undefined) out.maxSubdomains = maxSubdomains;
    } else if (endpointId === 'github-intel') {
        const repos = splitCsv('repos');
        if (repos) out.repos = repos;
        const mode = searchParams.get('mode');
        if (mode) out.mode = mode;
        const maxItems = parseIntParam('maxItemsPerRepo');
        if (maxItems !== undefined) out.maxItemsPerRepo = maxItems;
        const minReactions = parseIntParam('minReactions');
        if (minReactions !== undefined) out.minReactions = minReactions;
    }

    const outputFormat = searchParams.get('outputFormat');
    if (outputFormat) out.outputFormat = outputFormat;
    return out;
}

function getRequestBaseUrl(req, config) {
    if (process.env.X402_PUBLIC_BASE_URL) {
        return config.publicBaseUrl;
    }
    const host = req.headers?.host;
    if (!host) return config.publicBaseUrl;
    const proto = req.headers['x-forwarded-proto'] || 'http';
    return `${proto}://${host}`;
}

export function createX402GatewayServer({
    config: configOverride = null,
    configOptions = {},
    fetchImpl = fetch,
    facilitatorFetchImpl = fetch,
    sleepImpl = undefined,
    nowImpl = undefined,
    handlers = null,
} = {}) {
    const config = configOverride || loadGatewayConfig(configOptions);

    const coreHandlers = handlers || {
        'sec-edgar': (input) => runSecEdgarExtraction(input, { fetchImpl, sleepImpl, nowImpl }),
        'ssl-recon': (input) => runSslCtRecon(input, { fetchImpl, sleepImpl, nowImpl }),
        'github-intel': (input) => runGithubOssIntel(input, { fetchImpl, sleepImpl, nowImpl }),
    };

    const server = http.createServer(async (req, res) => {
        if (req.method === 'OPTIONS') {
            res.writeHead(204, CORS_HEADERS);
            res.end();
            return;
        }

        const baseUrl = getRequestBaseUrl(req, config);
        const parsedUrl = new URL(req.url || '/', baseUrl);
        const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';

        // 1. Health & readiness endpoint (free)
        if (req.method === 'GET' && pathname === '/health') {
            sendJson(res, 200, {
                status: 'ok',
                service: config.serviceName,
                version: config.serviceVersion,
                x402Version: config.x402Version,
                network: config.network,
                networkAlias: config.networkAlias,
                asset: config.asset,
                assetSymbol: config.assetSymbol,
                facilitatorUrl: config.facilitatorUrl,
                facilitatorAuthMode: config.facilitatorAuthMode,
                payToConfigured: !config.isPlaceholderWallet,
                endpointsCount: config.endpoints.length,
            });
            return;
        }

        // 2. Canonical x402 discovery manifest for Coinbase x402 Bazaar & payapi.market (free)
        if (req.method === 'GET' && (pathname === '/.well-known/x402.json' || pathname === '/api/catalog')) {
            sendJson(res, 200, buildDiscoveryManifest(config, baseUrl));
            return;
        }

        // 3. Native MCP JSON-RPC 2.0 Streamable HTTP endpoint (discovery free, tools/call x402-gated)
        if (req.method === 'POST' && pathname === '/mcp') {
            let rpc;
            try {
                rpc = await readJsonBody(req);
            } catch (err) {
                sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } });
                return;
            }

            const rpcId = rpc.id ?? null;
            if (rpc.method === 'initialize') {
                sendJson(res, 200, {
                    jsonrpc: '2.0',
                    id: rpcId,
                    result: {
                        protocolVersion: '2025-03-26',
                        serverInfo: { name: config.serviceName, version: config.serviceVersion },
                        capabilities: { tools: {} },
                    },
                });
                return;
            }

            if (rpc.method === 'tools/list') {
                sendJson(res, 200, {
                    jsonrpc: '2.0',
                    id: rpcId,
                    result: {
                        tools: config.endpoints.map((ep) => ({
                            name: ep.mcpToolName,
                            description: `${ep.description} [x402 Price: $${ep.priceUsd} ${config.assetSymbol} on ${config.network}]`,
                            inputSchema: ep.inputSchema,
                            annotations: {
                                readOnlyHint: true,
                                x402PriceUsd: ep.priceUsd,
                                x402Network: config.network,
                                x402Asset: config.asset,
                            },
                        })),
                    },
                });
                return;
            }

            if (rpc.method === 'tools/call') {
                const toolName = rpc.params?.name;
                const endpoint = config.endpointsByToolName.get(toolName);
                if (!endpoint) {
                    sendJson(res, 404, {
                        jsonrpc: '2.0',
                        id: rpcId,
                        error: { code: -32601, message: `Unknown MCP tool "${toolName}"` },
                    });
                    return;
                }

                const paymentCheck = await verifyAndSettlePayment({
                    headers: req.headers,
                    endpoint,
                    config,
                    resourceUrl: `${baseUrl}/mcp#${toolName}`,
                    fetchImpl: facilitatorFetchImpl,
                });

                if (!paymentCheck.ok) {
                    sendJson(res, paymentCheck.response.status, paymentCheck.response.body, paymentCheck.response.headers);
                    return;
                }

                try {
                    const args = rpc.params?.arguments || {};
                    const data = await coreHandlers[endpoint.id](args);
                    sendJson(res, 200, {
                        jsonrpc: '2.0',
                        id: rpcId,
                        result: {
                            content: [
                                {
                                    type: 'text',
                                    text: data.markdown || JSON.stringify(data, null, 2),
                                },
                            ],
                            structuredContent: data,
                            x402Billing: paymentCheck.receipt,
                        },
                    }, paymentCheck.responseHeaders);
                } catch (err) {
                    sendJson(res, 400, {
                        jsonrpc: '2.0',
                        id: rpcId,
                        error: { code: -32602, message: err.message },
                    }, paymentCheck.responseHeaders);
                }
                return;
            }

            sendJson(res, 400, {
                jsonrpc: '2.0',
                id: rpcId,
                error: { code: -32601, message: `Unsupported MCP method "${rpc.method}"` },
            });
            return;
        }

        // 4. Paid REST Endpoints (/api/sec-edgar, /api/ssl-recon, /api/github-intel)
        const endpoint = config.endpointsByPath.get(pathname);
        if (endpoint && endpoint.methods.includes(req.method)) {
            const paymentCheck = await verifyAndSettlePayment({
                headers: req.headers,
                endpoint,
                config,
                resourceUrl: `${baseUrl}${endpoint.path}`,
                fetchImpl: facilitatorFetchImpl,
            });

            if (!paymentCheck.ok) {
                sendJson(res, paymentCheck.response.status, paymentCheck.response.body, paymentCheck.response.headers);
                return;
            }

            let inputPayload = {};
            try {
                if (req.method === 'POST') {
                    inputPayload = await readJsonBody(req);
                } else {
                    inputPayload = parseQueryParamsForEndpoint(endpoint.id, parsedUrl.searchParams);
                }
            } catch (err) {
                sendJson(res, 400, { error: err.message }, paymentCheck.responseHeaders);
                return;
            }

            try {
                const executionResult = await coreHandlers[endpoint.id](inputPayload);
                sendJson(res, 200, {
                    ...executionResult,
                    x402Billing: paymentCheck.receipt,
                }, paymentCheck.responseHeaders);
            } catch (err) {
                sendJson(res, 400, {
                    error: err.message,
                    x402Billing: paymentCheck.receipt,
                }, paymentCheck.responseHeaders);
            }
            return;
        }

        // 5. Fallback 404
        sendJson(res, 404, {
            error: 'Not Found',
            discoveryUrl: `${baseUrl}/.well-known/x402.json`,
            endpoints: config.endpoints.map((ep) => `${ep.methods.join('|')} ${ep.path} ($${ep.priceUsd} ${config.assetSymbol})`),
        });
    });

    return { server, config };
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    const { server, config } = createX402GatewayServer();
    server.listen(config.port, () => {
        console.log(JSON.stringify({
            status: 'listening',
            service: config.serviceName,
            port: config.port,
            network: config.network,
            asset: config.asset,
            facilitatorUrl: config.facilitatorUrl,
            facilitatorAuthMode: config.facilitatorAuthMode,
            payTo: config.payToAddress,
            isPlaceholderWallet: config.isPlaceholderWallet,
            discovery: `${config.publicBaseUrl}/.well-known/x402.json`,
            mcpEndpoint: `${config.publicBaseUrl}/mcp`,
            endpoints: config.endpoints.map((e) => ({ path: e.path, priceUsd: e.priceUsd })),
        }, null, 2));
    });
}
