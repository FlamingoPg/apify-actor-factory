import { buildPaymentRequirements } from './middleware.js';

/**
 * Generates the `/.well-known/x402.json` discovery manifest compatible with
 * Coinbase x402 Bazaar and payapi.market directory crawlers.
 */
export function buildDiscoveryManifest(config, requestBaseUrl = null) {
    const baseUrl = (requestBaseUrl || config.publicBaseUrl).replace(/\/+$/, '');

    const endpoints = config.endpoints.map((ep) => {
        const url = `${baseUrl}${ep.path}`;
        const paymentReq = buildPaymentRequirements(ep, config, url);

        return {
            id: ep.id,
            title: ep.title,
            description: ep.description,
            method: 'POST',
            supportedMethods: ep.methods,
            path: ep.path,
            url,
            mcpToolName: ep.mcpToolName,
            category: ep.category,
            tags: ep.tags,
            pricing: {
                scheme: 'exact',
                priceUsd: ep.priceUsd,
                amountAtomic: ep.amountAtomic,
                currency: config.assetSymbol,
                decimals: config.assetDecimals,
                network: config.network,
                networkAlias: config.networkAlias,
                asset: config.asset,
                payTo: config.payToAddress,
            },
            accepts: paymentReq.accepts,
            extensions: paymentReq.extensions,
            inputSchema: ep.inputSchema,
            outputSchema: ep.outputSchema,
            exampleInput: ep.exampleInput,
        };
    });

    return {
        x402Version: config.x402Version,
        service: {
            name: config.serviceName,
            version: config.serviceVersion,
            description: 'Pay-per-call 10-endpoint B2B & AI-Agent MCP Intelligence Gateway settled natively in USDC via HTTP 402 (SEC EDGAR, SSL CT/RDAP, GitHub Intel, DNS/Email Security, Package CVE Supply-Chain, GLEIF KYB/LEI, DeFiLlama Protocol Risk, OpenAlex/arXiv Prior-Art, US Treasury/World Bank Macro, SSRF-Hardened Webpage-to-Markdown).',
            baseUrl,
            mcpEndpoint: `${baseUrl}/mcp`,
            healthEndpoint: `${baseUrl}/health`,
            openapiEndpoint: `${baseUrl}/openapi.json`,
            x402ScanDiscoveryEndpoint: `${baseUrl}/.well-known/x402`,
            compliance: '100% official public APIs only (data.sec.gov, crt.sh/CertSpotter, rdap.org, api.github.com, dns.google/cloudflare-dns.com, registry.npmjs.org, pypi.org, api.osv.dev, api.gleif.org, api.llama.fi, yields.llama.fi, api.openalex.org, export.arxiv.org, api.fiscaldata.treasury.gov, api.worldbank.org, plus SSRF-hardened public HTTP(S)).',
        },
        payment: {
            scheme: 'exact',
            network: config.network,
            networkAlias: config.networkAlias,
            networkLabel: config.networkLabel,
            asset: config.asset,
            assetSymbol: config.assetSymbol,
            assetDecimals: config.assetDecimals,
            payTo: config.payToAddress,
            facilitatorUrl: config.facilitatorUrl,
            supportedHeaders: {
                request: ['PAYMENT-SIGNATURE', 'X-PAYMENT'],
                challenge: ['PAYMENT-REQUIRED'],
                receipt: ['PAYMENT-RESPONSE', 'X-PAYMENT-RESPONSE'],
            },
        },
        discovery: {
            bazaarCompatible: true,
            payApiMarketCompatible: true,
            x402ScanCompatible: true,
            resources: endpoints.map((e) => e.url),
        },
        endpoints,
    };
}

/**
 * Generates the canonical x402scan.com discovery payload served at `GET /.well-known/x402`.
 */
export function buildX402ScanDiscovery(config, requestBaseUrl = null) {
    const baseUrl = (requestBaseUrl || config.publicBaseUrl).replace(/\/+$/, '');
    return {
        version: 1,
        resources: config.endpoints.map((ep) => `${baseUrl}${ep.path}`),
    };
}

/**
 * Generates a valid OpenAPI 3.1.0 specification served at `GET /openapi.json`
 * describing all 10 paid `POST /api/*` endpoints (with full JSON schemas & examples)
 * and marking free discovery/health/MCP routes with `"security": []`.
 */
export function buildOpenApiSpec(config, requestBaseUrl = null) {
    const baseUrl = (requestBaseUrl || config.publicBaseUrl).replace(/\/+$/, '');

    const paths = {
        '/health': {
            get: {
                operationId: 'getHealth',
                summary: 'Gateway health and readiness status',
                description: 'Returns service health, active x402 network, USDC asset contract, facilitator auth mode, and endpoint count.',
                tags: ['system'],
                security: [],
                responses: {
                    '200': {
                        description: 'Service is healthy and ready.',
                        content: {
                            'application/json': {
                                schema: {
                                    type: 'object',
                                    properties: {
                                        status: { type: 'string', example: 'ok' },
                                        service: { type: 'string' },
                                        version: { type: 'string' },
                                        x402Version: { type: 'integer' },
                                        network: { type: 'string' },
                                        asset: { type: 'string' },
                                        payToConfigured: { type: 'boolean' },
                                        endpointsCount: { type: 'integer' },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
        '/openapi.json': {
            get: {
                operationId: 'getOpenApiSpec',
                summary: 'OpenAPI 3.1.0 specification',
                description: 'Machine-readable OpenAPI 3.1.0 document for x402scan.com, payapi.market, and automated API clients.',
                tags: ['discovery'],
                security: [],
                responses: {
                    '200': {
                        description: 'OpenAPI 3.1.0 JSON document.',
                        content: {
                            'application/json': {
                                schema: { type: 'object' },
                            },
                        },
                    },
                },
            },
        },
        '/.well-known/x402': {
            get: {
                operationId: 'getX402ScanDiscovery',
                summary: 'x402scan.com discovery manifest',
                description: 'Returns the canonical { version: 1, resources: [...] } list of x402-monetized endpoints.',
                tags: ['discovery'],
                security: [],
                responses: {
                    '200': {
                        description: 'x402 discovery manifest.',
                        content: {
                            'application/json': {
                                schema: {
                                    type: 'object',
                                    required: ['version', 'resources'],
                                    properties: {
                                        version: { type: 'integer', example: 1 },
                                        resources: { type: 'array', items: { type: 'string', format: 'uri' } },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
        '/.well-known/x402.json': {
            get: {
                operationId: 'getX402FullManifest',
                summary: 'Extended x402 Bazaar & payapi.market discovery manifest',
                description: 'Full x402 v2 catalog with pricing, payment requirements, input/output schemas, and Bazaar metadata.',
                tags: ['discovery'],
                security: [],
                responses: {
                    '200': {
                        description: 'Extended x402 JSON manifest.',
                        content: {
                            'application/json': {
                                schema: { type: 'object' },
                            },
                        },
                    },
                },
            },
        },
        '/mcp': {
            post: {
                operationId: 'invokeMcpJsonRpc',
                summary: 'MCP JSON-RPC 2.0 Streamable HTTP endpoint',
                description: 'Free discovery for initialize and tools/list; tools/call is gated by x402 USDC payment.',
                tags: ['mcp'],
                security: [],
                requestBody: {
                    required: true,
                    content: {
                        'application/json': {
                            schema: {
                                type: 'object',
                                required: ['jsonrpc', 'method'],
                                properties: {
                                    jsonrpc: { type: 'string', const: '2.0' },
                                    id: { type: ['string', 'integer', 'null'] },
                                    method: { type: 'string', enum: ['initialize', 'tools/list', 'tools/call'] },
                                    params: { type: 'object' },
                                },
                            },
                            example: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
                        },
                    },
                },
                responses: {
                    '200': {
                        description: 'MCP JSON-RPC 2.0 response.',
                        content: {
                            'application/json': {
                                schema: { type: 'object' },
                            },
                        },
                    },
                    '402': {
                        description: 'Payment Required for tools/call without a valid x402 payment header.',
                        content: {
                            'application/json': {
                                schema: { $ref: '#/components/schemas/X402PaymentRequired' },
                            },
                        },
                    },
                },
            },
        },
    };

    for (const ep of config.endpoints) {
        paths[ep.path] = {
            post: {
                operationId: ep.mcpToolName,
                summary: ep.title,
                description: `${ep.description} (x402 Price: $${ep.priceUsd} ${config.assetSymbol} on ${config.network})`,
                tags: [ep.category],
                security: [
                    { x402PaymentSignature: [] },
                    { x402LegacyPayment: [] },
                ],
                'x-x402': {
                    version: config.x402Version,
                    scheme: 'exact',
                    priceUsd: ep.priceUsd,
                    amountAtomic: ep.amountAtomic,
                    network: config.network,
                    asset: config.asset,
                    assetSymbol: config.assetSymbol,
                    payTo: config.payToAddress,
                    mcpToolName: ep.mcpToolName,
                },
                requestBody: {
                    required: true,
                    content: {
                        'application/json': {
                            schema: ep.inputSchema,
                            example: ep.exampleInput,
                        },
                    },
                },
                responses: {
                    '200': {
                        description: `${ep.title} structured intelligence response with x402 settlement receipt.`,
                        headers: {
                            'PAYMENT-RESPONSE': {
                                description: 'Base64-encoded x402 v2 payment settlement receipt.',
                                schema: { type: 'string' },
                            },
                        },
                        content: {
                            'application/json': {
                                schema: ep.outputSchema,
                            },
                        },
                    },
                    '402': {
                        description: `Payment Required ($${ep.priceUsd} ${config.assetSymbol} on ${config.network}).`,
                        headers: {
                            'PAYMENT-REQUIRED': {
                                description: 'Base64-encoded x402 v2 payment requirements payload.',
                                schema: { type: 'string' },
                            },
                        },
                        content: {
                            'application/json': {
                                schema: { $ref: '#/components/schemas/X402PaymentRequired' },
                            },
                        },
                    },
                    '400': {
                        description: 'Invalid request parameters after payment settlement.',
                        content: {
                            'application/json': {
                                schema: {
                                    type: 'object',
                                    properties: {
                                        error: { type: 'string' },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        };
    }

    return {
        openapi: '3.1.0',
        info: {
            title: 'Apify Actor Factory x402 USDC MCP Gateway',
            version: config.serviceVersion,
            description: 'Pay-per-call 10-endpoint B2B & AI-Agent Intelligence Gateway settled natively in Base Mainnet USDC via HTTP 402 (compatible with x402scan.com, payapi.market, Coinbase x402 Bazaar, and MCP Streamable HTTP).',
        },
        servers: [
            {
                url: baseUrl,
                description: 'x402 USDC MCP Gateway Server',
            },
        ],
        paths,
        components: {
            securitySchemes: {
                x402PaymentSignature: {
                    type: 'apiKey',
                    in: 'header',
                    name: 'PAYMENT-SIGNATURE',
                    description: 'x402 v2 Base64-encoded payment signature payload.',
                },
                x402LegacyPayment: {
                    type: 'apiKey',
                    in: 'header',
                    name: 'X-PAYMENT',
                    description: 'x402 v1 compatible Base64-encoded payment payload.',
                },
            },
            schemas: {
                X402PaymentRequired: {
                    type: 'object',
                    required: ['x402Version', 'error', 'accepts'],
                    properties: {
                        x402Version: { type: 'integer', example: 2 },
                        error: { type: 'string', example: 'Payment Required' },
                        resource: {
                            type: 'object',
                            properties: {
                                url: { type: 'string', format: 'uri' },
                                description: { type: 'string' },
                                mimeType: { type: 'string' },
                            },
                        },
                        accepts: {
                            type: 'array',
                            items: {
                                type: 'object',
                                properties: {
                                    scheme: { type: 'string', example: 'exact' },
                                    network: { type: 'string', example: config.network },
                                    amount: { type: 'string' },
                                    asset: { type: 'string', example: config.asset },
                                    payTo: { type: 'string' },
                                    maxTimeoutSeconds: { type: 'integer', example: 300 },
                                    extra: {
                                        type: 'object',
                                        properties: {
                                            name: { type: 'string', example: 'USD Coin' },
                                            version: { type: 'string', example: '2' },
                                        },
                                    },
                                },
                            },
                        },
                        extensions: {
                            type: 'object',
                            properties: {
                                bazaar: { type: 'object' },
                            },
                        },
                    },
                },
            },
        },
    };
}
