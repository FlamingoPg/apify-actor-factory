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
            resources: endpoints.map((e) => e.url),
        },
        endpoints,
    };
}
