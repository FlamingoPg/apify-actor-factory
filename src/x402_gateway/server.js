import http from 'node:http';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { runSecEdgarExtraction } from '../../actors/sec-edgar-filings-mcp/src/core.js';
import { runSslCtRecon } from '../../actors/ssl-ct-subdomain-recon-mcp/src/core.js';
import { runGithubOssIntel } from '../../actors/github-bounty-oss-intel-mcp/src/core.js';

import { runDnsEmailSecurity } from './modules/dns_email_security.js';
import { runPkgSupplyChain } from './modules/pkg_supply_chain.js';
import { runEntityCompliance } from './modules/entity_compliance.js';
import { runDefiProtocolRisk } from './modules/defi_protocol_risk.js';
import { runArxivOpenAlexIntel } from './modules/arxiv_openalex_intel.js';
import { runUsMacroTreasury } from './modules/us_macro_treasury.js';
import { runWebpageMarkdown } from './modules/webpage_markdown.js';

import { loadGatewayConfig } from './config.js';
import {
    buildDiscoveryManifest,
    buildOpenApiSpec,
    buildX402ScanDiscovery,
} from './discovery.js';
import { verifyAndSettlePayment } from './middleware.js';

const CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-PAYMENT, PAYMENT-SIGNATURE',
    'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-402-Version',
};

function writeResponse(res, status, headers, body = undefined) {
    if (typeof res.writeHead === 'function') {
        res.writeHead(status, headers);
    } else {
        res.statusCode = status;
        if (typeof res.setHeader === 'function') {
            for (const [k, v] of Object.entries(headers)) {
                res.setHeader(k, v);
            }
        }
    }
    res.end(body);
}

function sendJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload, null, 2);
    writeResponse(res, status, {
        ...CORS_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
        ...extraHeaders,
    }, body);
}

function parsePreloadedBody(value, maxBytes) {
    if (value === null) {
        return {};
    }
    if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
        if (value.byteLength > maxBytes) {
            throw new Error('Request payload too large');
        }
        const raw = Buffer.from(value).toString('utf8').trim();
        if (!raw) return {};
        try {
            return JSON.parse(raw);
        } catch {
            throw new Error('Invalid JSON request body');
        }
    }
    if (typeof value === 'string') {
        if (Buffer.byteLength(value, 'utf8') > maxBytes) {
            throw new Error('Request payload too large');
        }
        const raw = value.trim();
        if (!raw) return {};
        try {
            return JSON.parse(raw);
        } catch {
            throw new Error('Invalid JSON request body');
        }
    }
    if (typeof value === 'object') {
        const serializedSize = Buffer.byteLength(JSON.stringify(value), 'utf8');
        if (serializedSize > maxBytes) {
            throw new Error('Request payload too large');
        }
        return value;
    }
    throw new Error('Invalid JSON request body');
}

export async function readJsonBody(req, maxBytes = 256 * 1024) {
    // Support pre-parsed or lazy-getter req.body (Vercel @vercel/node, Express, or mock requests)
    if (req && ('body' in req || Object.prototype.hasOwnProperty.call(req, 'body'))) {
        let preParsedBody;
        try {
            preParsedBody = req.body;
        } catch {
            throw new Error('Invalid JSON request body');
        }
        if (preParsedBody !== undefined) {
            return parsePreloadedBody(preParsedBody, maxBytes);
        }
    }

    if (req && req.rawBody !== undefined) {
        return parsePreloadedBody(req.rawBody, maxBytes);
    }

    // If the underlying stream was already consumed (e.g. empty POST on Vercel) or is non-streaming
    if (!req || typeof req.on !== 'function' || req.readableEnded) {
        return {};
    }

    return new Promise((resolvePromise, rejectPromise) => {
        const chunks = [];
        let total = 0;
        req.on('data', (chunk) => {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            total += buf.length;
            if (total > maxBytes) {
                rejectPromise(new Error('Request payload too large'));
                if (typeof req.destroy === 'function') {
                    req.destroy();
                }
                return;
            }
            chunks.push(buf);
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
        const tickers = splitCsv('tickers') || splitCsv('ticker');
        if (tickers) out.tickers = tickers;
        const formTypes = splitCsv('formTypes') || splitCsv('filingTypes');
        if (formTypes) out.formTypes = formTypes;
        const maxFilings = parseIntParam('maxFilingsPerTicker') ?? parseIntParam('limit');
        if (maxFilings !== undefined) out.maxFilingsPerTicker = maxFilings;
        const includeFacts = parseBool('includeFactsSummary');
        if (includeFacts !== undefined) out.includeFactsSummary = includeFacts;
        const parseF4 = parseBool('parseForm4Details');
        if (parseF4 !== undefined) out.parseForm4Details = parseF4;
    } else if (endpointId === 'ssl-recon') {
        const domains = splitCsv('domains') || splitCsv('domain');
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
        if (repos) {
            out.repos = repos;
        } else {
            const owner = searchParams.get('owner');
            const repo = searchParams.get('repo');
            if (owner && repo) out.repos = [`${owner.trim()}/${repo.trim()}`];
            else if (repo && repo.includes('/')) out.repos = [repo.trim()];
        }
        const mode = searchParams.get('mode');
        if (mode) out.mode = mode;
        const maxItems = parseIntParam('maxItemsPerRepo');
        if (maxItems !== undefined) out.maxItemsPerRepo = maxItems;
        const minReactions = parseIntParam('minReactions');
        if (minReactions !== undefined) out.minReactions = minReactions;
    } else if (endpointId === 'dns-email-security') {
        const domains = splitCsv('domains');
        if (domains) out.domains = domains;
        const domain = searchParams.get('domain');
        if (domain) out.domain = domain;
        const checkDkim = parseBool('checkDkim');
        if (checkDkim !== undefined) out.checkDkim = checkDkim;
        const dkimSelectors = splitCsv('dkimSelectors');
        if (dkimSelectors) out.dkimSelectors = dkimSelectors;
    } else if (endpointId === 'pkg-supply-chain') {
        const packages = splitCsv('packages');
        if (packages) out.packages = packages;
        const ecosystem = searchParams.get('ecosystem');
        if (ecosystem) out.ecosystem = ecosystem;
        const name = searchParams.get('name');
        if (name) out.name = name;
        const version = searchParams.get('version');
        if (version) out.version = version;
        const includeVulns = parseBool('includeVulnerabilities');
        if (includeVulns !== undefined) out.includeVulnerabilities = includeVulns;
        const maxVulns = parseIntParam('maxVulnsPerPackage');
        if (maxVulns !== undefined) out.maxVulnsPerPackage = maxVulns;
    } else if (endpointId === 'entity-compliance') {
        const query = searchParams.get('query');
        if (query) out.query = query;
        const lei = searchParams.get('lei');
        if (lei) out.lei = lei;
        const ticker = searchParams.get('ticker');
        if (ticker) out.ticker = ticker;
        const includeRel = parseBool('includeRelationships');
        if (includeRel !== undefined) out.includeRelationships = includeRel;
        const includeSec = parseBool('includeSecCrossCheck');
        if (includeSec !== undefined) out.includeSecCrossCheck = includeSec;
        const maxMatches = parseIntParam('maxMatches');
        if (maxMatches !== undefined) out.maxMatches = maxMatches;
    } else if (endpointId === 'defi-protocol-risk') {
        const protocol = searchParams.get('protocol');
        if (protocol) out.protocol = protocol;
        const protocols = splitCsv('protocols');
        if (protocols) out.protocols = protocols;
        const includeYieldPools = parseBool('includeYieldPools');
        if (includeYieldPools !== undefined) out.includeYieldPools = includeYieldPools;
        const maxPools = parseIntParam('maxPools');
        if (maxPools !== undefined) out.maxPools = maxPools;
        const minPoolTvlUsd = parseIntParam('minPoolTvlUsd');
        if (minPoolTvlUsd !== undefined) out.minPoolTvlUsd = minPoolTvlUsd;
    } else if (endpointId === 'arxiv-openalex-intel') {
        const query = searchParams.get('query');
        if (query) out.query = query;
        const maxResults = parseIntParam('maxResults');
        if (maxResults !== undefined) out.maxResults = maxResults;
        const fromYear = parseIntParam('fromYear');
        if (fromYear !== undefined) out.fromYear = fromYear;
        const sortBy = searchParams.get('sortBy');
        if (sortBy) out.sortBy = sortBy;
        const sources = splitCsv('sources');
        if (sources) out.sources = sources;
    } else if (endpointId === 'us-macro-treasury') {
        const country = searchParams.get('country');
        if (country) out.country = country;
        const includeTreasuryRates = parseBool('includeTreasuryRates');
        if (includeTreasuryRates !== undefined) out.includeTreasuryRates = includeTreasuryRates;
        const includeDebtTrend = parseBool('includeDebtTrend');
        if (includeDebtTrend !== undefined) out.includeDebtTrend = includeDebtTrend;
        const includeWorldBank = parseBool('includeWorldBank');
        if (includeWorldBank !== undefined) out.includeWorldBank = includeWorldBank;
        const indicators = splitCsv('indicators');
        if (indicators) out.indicators = indicators;
    } else if (endpointId === 'webpage-markdown') {
        const url = searchParams.get('url');
        if (url) out.url = url;
        const includeLinks = parseBool('includeLinks');
        if (includeLinks !== undefined) out.includeLinks = includeLinks;
        const includeJsonLd = parseBool('includeJsonLd');
        if (includeJsonLd !== undefined) out.includeJsonLd = includeJsonLd;
        const mainContentOnly = parseBool('mainContentOnly');
        if (mainContentOnly !== undefined) out.mainContentOnly = mainContentOnly;
        const maxChars = parseIntParam('maxChars');
        if (maxChars !== undefined) out.maxChars = maxChars;
        const maxLinks = parseIntParam('maxLinks');
        if (maxLinks !== undefined) out.maxLinks = maxLinks;
    }

    const outputFormat = searchParams.get('outputFormat');
    if (outputFormat) out.outputFormat = outputFormat;
    return out;
}

function getHeaderValue(headers, name) {
    if (!headers || typeof headers !== 'object') return null;
    const target = name.toLowerCase();
    for (const [key, val] of Object.entries(headers)) {
        if (key.toLowerCase() === target) {
            const raw = Array.isArray(val) ? val[0] : val;
            if (raw === undefined || raw === null) return null;
            const first = String(raw).split(',')[0].trim();
            return first || null;
        }
    }
    return null;
}

export function resolveRequestBaseUrl(req, config, { defaultProtocol = 'http' } = {}) {
    if (config.hasExplicitPublicBaseUrl) {
        return config.publicBaseUrl;
    }
    const host = getHeaderValue(req?.headers, 'x-forwarded-host')
        || getHeaderValue(req?.headers, 'host');
    if (!host) return config.publicBaseUrl;
    const proto = getHeaderValue(req?.headers, 'x-forwarded-proto') || defaultProtocol;
    return `${proto}://${host}`.replace(/\/+$/, '');
}

function resolveRequestUrl(req) {
    const rawUrl = typeof req?.url === 'string' && req.url.trim() ? req.url.trim() : '/';
    if (rawUrl === '/api/index.js' || rawUrl === '/api/index') {
        const original = req?.originalUrl
            || getHeaderValue(req?.headers, 'x-vercel-original-url')
            || getHeaderValue(req?.headers, 'x-original-url')
            || getHeaderValue(req?.headers, 'x-forwarded-uri');
        if (original && original !== rawUrl) {
            return original.startsWith('/') || /^https?:\/\//i.test(original) ? original : `/${original}`;
        }
    }
    if (rawUrl.startsWith('/') || /^https?:\/\//i.test(rawUrl)) {
        return rawUrl;
    }
    return `/${rawUrl}`;
}

function normalizeEndpointInput(endpointId, rawInput) {
    if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
        return rawInput;
    }
    const input = { ...rawInput };

    if (endpointId === 'sec-edgar') {
        if (!input.tickers && typeof input.ticker === 'string' && input.ticker.trim()) {
            input.tickers = [input.ticker.trim()];
        }
        if (!input.formTypes && Array.isArray(input.filingTypes)) {
            input.formTypes = input.filingTypes;
        }
        if (input.maxFilingsPerTicker === undefined && input.limit !== undefined) {
            input.maxFilingsPerTicker = input.limit;
        }
    } else if (endpointId === 'ssl-recon') {
        if (!input.domains && typeof input.domain === 'string' && input.domain.trim()) {
            input.domains = [input.domain.trim()];
        }
    } else if (endpointId === 'github-intel') {
        if (!input.repos) {
            if (typeof input.owner === 'string' && typeof input.repo === 'string' && input.owner.trim() && input.repo.trim()) {
                input.repos = [`${input.owner.trim()}/${input.repo.trim()}`];
            } else if (typeof input.repo === 'string' && input.repo.includes('/')) {
                input.repos = [input.repo.trim()];
            }
        }
    } else if (endpointId === 'arxiv-openalex-intel') {
        if (input.maxResults === undefined && input.limit !== undefined) {
            input.maxResults = input.limit;
        }
    }

    return input;
}

export function createX402RequestHandler({
    config: configOverride = null,
    configOptions = {},
    fetchImpl = fetch,
    facilitatorFetchImpl = fetch,
    dnsLookupImpl = null,
    sleepImpl = undefined,
    nowImpl = undefined,
    handlers = null,
    defaultProtocol = 'http',
} = {}) {
    const config = configOverride || loadGatewayConfig(configOptions);

    const defaultHandlers = {
        'sec-edgar': (input) => runSecEdgarExtraction(input, { fetchImpl, sleepImpl, nowImpl }),
        'ssl-recon': (input) => runSslCtRecon(input, { fetchImpl, sleepImpl, nowImpl }),
        'github-intel': (input) => runGithubOssIntel(input, { fetchImpl, sleepImpl, nowImpl }),
        'dns-email-security': (input) => runDnsEmailSecurity(input, { fetchImpl, nowImpl }),
        'pkg-supply-chain': (input) => runPkgSupplyChain(input, { fetchImpl, nowImpl }),
        'entity-compliance': (input) => runEntityCompliance(input, { fetchImpl, nowImpl }),
        'defi-protocol-risk': (input) => runDefiProtocolRisk(input, { fetchImpl, nowImpl }),
        'arxiv-openalex-intel': (input) => runArxivOpenAlexIntel(input, { fetchImpl, nowImpl }),
        'us-macro-treasury': (input) => runUsMacroTreasury(input, { fetchImpl, nowImpl }),
        'webpage-markdown': (input) => runWebpageMarkdown(input, { fetchImpl, dnsLookupImpl, nowImpl }),
    };

    const coreHandlers = handlers ? { ...defaultHandlers, ...handlers } : defaultHandlers;

    const handler = async (req, res) => {
        const method = String(req?.method || 'GET').toUpperCase();
        if (method === 'OPTIONS') {
            writeResponse(res, 204, CORS_HEADERS);
            return;
        }

        const baseUrl = resolveRequestBaseUrl(req, config, { defaultProtocol });
        const requestUrl = resolveRequestUrl(req);
        const parsedUrl = new URL(requestUrl, baseUrl);
        const pathname = parsedUrl.pathname.replace(/\/+$/, '') || '/';

        // 1. Health & readiness endpoint (free)
        if (method === 'GET' && pathname === '/health') {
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

        // 2. Canonical x402 discovery manifests & OpenAPI 3.1.0 spec (free)
        if (method === 'GET' && pathname === '/.well-known/x402') {
            sendJson(res, 200, buildX402ScanDiscovery(config, baseUrl));
            return;
        }

        if (method === 'GET' && (pathname === '/.well-known/x402.json' || pathname === '/api/catalog')) {
            sendJson(res, 200, buildDiscoveryManifest(config, baseUrl));
            return;
        }

        if (method === 'GET' && pathname === '/openapi.json') {
            sendJson(res, 200, buildOpenApiSpec(config, baseUrl));
            return;
        }

        // 3. Native MCP JSON-RPC 2.0 Streamable HTTP endpoint (discovery free, tools/call x402-gated)
        if (method === 'POST' && pathname === '/mcp') {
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
                    const args = normalizeEndpointInput(endpoint.id, rpc.params?.arguments || {});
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

        // 4. Paid REST Endpoints (all 10 /api/* routes)
        // Strictly execute x402 HTTP 402 payment challenge BEFORE any request body parsing or validation,
        // and serve the same HTTP 402 challenge on both POST (including empty {}) and GET crawler probes.
        const endpoint = config.endpointsByPath.get(pathname);
        if (endpoint && endpoint.methods.includes(method)) {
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
                if (method === 'POST') {
                    inputPayload = await readJsonBody(req);
                } else {
                    inputPayload = parseQueryParamsForEndpoint(endpoint.id, parsedUrl.searchParams);
                }
            } catch (err) {
                sendJson(res, 400, { error: err.message }, paymentCheck.responseHeaders);
                return;
            }

            try {
                const normalizedInput = normalizeEndpointInput(endpoint.id, inputPayload);
                const executionResult = await coreHandlers[endpoint.id](normalizedInput);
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
    };

    return { handler, config };
}

export function createX402GatewayServer(options = {}) {
    const { handler, config } = createX402RequestHandler(options);
    const server = http.createServer(handler);
    return { server, config, handler };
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
