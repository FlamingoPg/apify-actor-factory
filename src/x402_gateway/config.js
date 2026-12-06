import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { CDP_FACILITATOR_URL } from './cdp_auth.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, '..', '..');

export const NETWORK_CONFIGS = {
    'eip155:8453': {
        network: 'eip155:8453',
        networkAlias: 'base',
        label: 'Base Mainnet',
        asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        assetSymbol: 'USDC',
        assetDecimals: 6,
        eip712Domain: { name: 'USD Coin', version: '2' },
    },
    'eip155:84532': {
        network: 'eip155:84532',
        networkAlias: 'base-sepolia',
        label: 'Base Sepolia Testnet',
        asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
        assetSymbol: 'USDC',
        assetDecimals: 6,
        eip712Domain: { name: 'USDC', version: '2' },
    },
    'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': {
        network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        networkAlias: 'solana',
        label: 'Solana Mainnet',
        asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        assetSymbol: 'USDC',
        assetDecimals: 6,
        eip712Domain: null,
    },
};

const NETWORK_ALIASES = {
    base: 'eip155:8453',
    'base-mainnet': 'eip155:8453',
    'eip155:8453': 'eip155:8453',
    'base-sepolia': 'eip155:84532',
    'eip155:84532': 'eip155:84532',
    solana: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    'solana-mainnet': 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
};

export const PLACEHOLDER_PAY_TO = '0x000000000000000000000000000000000000dEaD';

export function resolveNetworkConfig(rawNetwork = 'eip155:8453') {
    const key = NETWORK_ALIASES[String(rawNetwork || '').trim().toLowerCase()]
        || NETWORK_ALIASES[String(rawNetwork || '').trim()]
        || 'eip155:8453';
    return NETWORK_CONFIGS[key];
}

export function usdToUsdcAtomic(priceUsd) {
    const numeric = Number(priceUsd);
    if (!Number.isFinite(numeric) || numeric < 0) {
        throw new Error(`Invalid USDC price: ${priceUsd}`);
    }
    return String(Math.round(numeric * 1_000_000));
}

const schemaCache = new Map();

function loadActorMcpSchema(actorName) {
    if (!schemaCache.has(actorName)) {
        const schemaPath = join(REPO_ROOT, 'actors', actorName, 'mcp_tool_schema.json');
        schemaCache.set(actorName, JSON.parse(readFileSync(schemaPath, 'utf8')));
    }
    return schemaCache.get(actorName);
}

export function buildEndpointCatalog() {
    const secSchema = loadActorMcpSchema('sec-edgar-filings-mcp');
    const sslSchema = loadActorMcpSchema('ssl-ct-subdomain-recon-mcp');
    const ghSchema = loadActorMcpSchema('github-bounty-oss-intel-mcp');

    return [
        {
            id: 'sec-edgar',
            path: '/api/sec-edgar',
            methods: ['POST', 'GET'],
            actorName: 'sec-edgar-filings-mcp',
            mcpToolName: secSchema.name,
            title: secSchema.title,
            description: secSchema.description,
            priceUsd: '0.05',
            amountAtomic: usdToUsdcAtomic('0.05'),
            category: 'finance',
            tags: ['sec', 'edgar', 'xbrl', '10-k', 'form-4', 'insider-trading', 'mcp'],
            exampleInput: {
                tickers: ['AAPL'],
                formTypes: ['10-K', '10-Q', '8-K', '4'],
                maxFilingsPerTicker: 5,
                includeFactsSummary: true,
                outputFormat: 'mcp_markdown',
            },
            inputSchema: secSchema.inputSchema,
            outputSchema: secSchema.outputSchema,
        },
        {
            id: 'ssl-recon',
            path: '/api/ssl-recon',
            methods: ['POST', 'GET'],
            actorName: 'ssl-ct-subdomain-recon-mcp',
            mcpToolName: sslSchema.name,
            title: sslSchema.title,
            description: sslSchema.description,
            priceUsd: '0.03',
            amountAtomic: usdToUsdcAtomic('0.03'),
            category: 'security',
            tags: ['devsecops', 'ssl', 'certificate-transparency', 'subdomains', 'rdap', 'easm', 'mcp'],
            exampleInput: {
                domains: ['iana.org'],
                includeExpired: false,
                expiryWarningDays: 30,
                includeRdap: true,
                maxSubdomains: 25,
                outputFormat: 'mcp_markdown',
            },
            inputSchema: sslSchema.inputSchema,
            outputSchema: sslSchema.outputSchema,
        },
        {
            id: 'github-intel',
            path: '/api/github-intel',
            methods: ['POST', 'GET'],
            actorName: 'github-bounty-oss-intel-mcp',
            mcpToolName: ghSchema.name,
            title: ghSchema.title,
            description: ghSchema.description,
            priceUsd: '0.04',
            amountAtomic: usdToUsdcAtomic('0.04'),
            category: 'developer-tools',
            tags: ['github', 'bounties', 'algora', 'oss', 'releases', 'pain-points', 'mcp'],
            exampleInput: {
                repos: ['apify/crawlee'],
                mode: 'full',
                maxItemsPerRepo: 10,
                minReactions: 1,
                outputFormat: 'mcp_markdown',
            },
            inputSchema: ghSchema.inputSchema,
            outputSchema: ghSchema.outputSchema,
        },
    ];
}

export function loadGatewayConfig(overrides = {}) {
    const env = overrides.env || process.env;
    const networkConfig = resolveNetworkConfig(overrides.network || env.X402_NETWORK || 'eip155:8453');
    const rawPayTo = String(overrides.payToAddress ?? env.X402_PAY_TO_ADDRESS ?? '').trim();
    const payToAddress = rawPayTo || PLACEHOLDER_PAY_TO;
    const isPlaceholderWallet = !rawPayTo || rawPayTo === PLACEHOLDER_PAY_TO;

    const port = Number.parseInt(String(overrides.port ?? env.PORT ?? '4020'), 10) || 4020;
    const explicitPublicBaseUrl = String(
        overrides.publicBaseUrl || env.X402_PUBLIC_BASE_URL || ''
    ).trim();
    const vercelFallbackUrl = env.VERCEL_URL
        ? `https://${String(env.VERCEL_URL).replace(/^https?:\/\//i, '').trim()}`
        : '';
    const publicBaseUrl = String(
        explicitPublicBaseUrl || vercelFallbackUrl || `http://localhost:${port}`
    ).replace(/\/+$/, '');
    const hasExplicitPublicBaseUrl = Boolean(explicitPublicBaseUrl);

    const cdpApiKeyId = String(overrides.cdpApiKeyId ?? env.CDP_API_KEY_ID ?? '').trim() || null;
    const cdpApiKeySecret = String(overrides.cdpApiKeySecret ?? env.CDP_API_KEY_SECRET ?? '').trim() || null;
    const hasCdpCredentials = Boolean(cdpApiKeyId && cdpApiKeySecret);

    const explicitFacilitatorUrl = String(
        overrides.facilitatorUrl || env.X402_FACILITATOR_URL || ''
    ).trim();
    const defaultFacilitatorUrl = hasCdpCredentials ? CDP_FACILITATOR_URL : 'https://x402.org/facilitator';
    const facilitatorUrl = (explicitFacilitatorUrl || defaultFacilitatorUrl).replace(/\/+$/, '');

    const isUnauthenticatedPublicFacilitator = /^https?:\/\/(facilitator\.payai\.network|x402\.org)(\/|$)/i.test(facilitatorUrl);
    const cdpAuthEnabled = hasCdpCredentials && !isUnauthenticatedPublicFacilitator;
    const facilitatorAuthMode = cdpAuthEnabled ? 'cdp_jwt' : 'unauthenticated';

    const testBypassToken = String(
        overrides.testBypassToken ?? env.X402_TEST_BYPASS_TOKEN ?? ''
    ).trim() || null;

    const endpoints = buildEndpointCatalog();

    const config = {
        serviceName: 'apify-actor-factory-x402-gateway',
        serviceVersion: '1.0.0',
        x402Version: 2,
        port,
        publicBaseUrl,
        hasExplicitPublicBaseUrl,
        facilitatorUrl,
        facilitatorAuthMode,
        payToAddress,
        isPlaceholderWallet,
        network: networkConfig.network,
        networkAlias: networkConfig.networkAlias,
        networkLabel: networkConfig.label,
        asset: networkConfig.asset,
        assetSymbol: networkConfig.assetSymbol,
        assetDecimals: networkConfig.assetDecimals,
        eip712Domain: networkConfig.eip712Domain,
        maxTimeoutSeconds: Number.parseInt(String(overrides.maxTimeoutSeconds ?? env.X402_MAX_TIMEOUT_SECONDS ?? '300'), 10) || 300,
        testBypassToken,
        endpoints,
        endpointsByPath: new Map(endpoints.map((ep) => [ep.path, ep])),
        endpointsByToolName: new Map(endpoints.map((ep) => [ep.mcpToolName, ep])),
    };

    // Keep CDP credentials non-enumerable so JSON.stringify(config) can never leak secrets
    Object.defineProperty(config, 'cdpCredentials', {
        value: cdpAuthEnabled ? Object.freeze({ apiKeyId: cdpApiKeyId, apiKeySecret: cdpApiKeySecret }) : null,
        enumerable: false,
        writable: false,
        configurable: false,
    });

    return config;
}
