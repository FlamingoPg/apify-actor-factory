import { createHash } from 'node:crypto';
import { buildCdpAuthHeaders } from './cdp_auth.js';

/**
 * Standard HTTP 402 Payment Required middleware implementing the x402 protocol
 * (compatible with both x402 v1 `X-PAYMENT` / `X-PAYMENT-RESPONSE` and
 * x402 v2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`).
 */

export function encodeBase64Json(obj) {
    return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

export function decodeBase64Json(rawHeader) {
    const trimmed = String(rawHeader || '').trim();
    if (!trimmed) return null;
    try {
        if (trimmed.startsWith('{')) {
            return JSON.parse(trimmed);
        }
        const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
        return JSON.parse(decoded);
    } catch {
        return null;
    }
}

export function buildPaymentRequirements(endpoint, config, resourceUrl = null) {
    const resolvedUrl = resourceUrl || `${config.publicBaseUrl}${endpoint.path}`;
    const acceptEntry = {
        scheme: 'exact',
        network: config.network,
        networkAlias: config.networkAlias,
        maxAmountRequired: endpoint.amountAtomic,
        amount: endpoint.amountAtomic,
        priceUsd: endpoint.priceUsd,
        asset: config.asset,
        assetSymbol: config.assetSymbol,
        assetDecimals: config.assetDecimals,
        payTo: config.payToAddress,
        maxTimeoutSeconds: config.maxTimeoutSeconds,
        resource: resolvedUrl,
        description: endpoint.description,
        mimeType: 'application/json',
        extra: {
            ...(config.eip712Domain ? {
                name: config.eip712Domain.name,
                version: config.eip712Domain.version,
            } : {}),
            bazaar: {
                discoverable: true,
                category: endpoint.category,
                mcpTool: endpoint.mcpToolName,
            },
        },
    };

    return {
        x402Version: config.x402Version,
        error: 'Payment Required',
        resource: {
            url: resolvedUrl,
            description: endpoint.description,
            mimeType: 'application/json',
        },
        accepts: [acceptEntry],
    };
}

export function build402Response(endpoint, config, { reason = 'Payment Required', resourceUrl = null } = {}) {
    const requirements = buildPaymentRequirements(endpoint, config, resourceUrl);
    requirements.error = reason;

    return {
        status: 402,
        headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'PAYMENT-REQUIRED': encodeBase64Json(requirements),
            'X-402-Version': String(config.x402Version),
            'Cache-Control': 'no-store',
        },
        body: requirements,
    };
}

export function extractPaymentHeader(headers = {}) {
    const normalized = {};
    for (const [k, v] of Object.entries(headers || {})) {
        normalized[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
    }
    if (normalized['payment-signature']) {
        return { headerName: 'PAYMENT-SIGNATURE', rawValue: String(normalized['payment-signature']).trim() };
    }
    if (normalized['x-payment']) {
        return { headerName: 'X-PAYMENT', rawValue: String(normalized['x-payment']).trim() };
    }
    return null;
}

function makeDeterministicTestTxHash(endpointId, rawCredential) {
    return '0x' + createHash('sha256')
        .update(`${endpointId}:${rawCredential}`)
        .digest('hex');
}

function networkMatches(claimedNetwork, config) {
    if (!claimedNetwork) return true;
    const norm = String(claimedNetwork).trim().toLowerCase();
    return norm === config.network.toLowerCase() || norm === config.networkAlias.toLowerCase();
}

export async function verifyAndSettlePayment({
    headers,
    endpoint,
    config,
    resourceUrl = null,
    fetchImpl = fetch,
}) {
    const extracted = extractPaymentHeader(headers);
    if (!extracted || !extracted.rawValue) {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: 'Missing X-PAYMENT or PAYMENT-SIGNATURE header',
                resourceUrl,
            }),
        };
    }

    const requirements = buildPaymentRequirements(endpoint, config, resourceUrl);
    const primaryRequirement = requirements.accepts[0];
    const requiredAtomic = BigInt(primaryRequirement.maxAmountRequired);

    // Path 1: Explicit test/verification credential (only enabled when testBypassToken is configured)
    if (config.testBypassToken) {
        if (extracted.rawValue === `test:${config.testBypassToken}`) {
            const txHash = makeDeterministicTestTxHash(endpoint.id, extracted.rawValue);
            return buildSettledResult({
                endpoint,
                config,
                payer: '0xTestClient000000000000000000000000000001',
                txHash,
                headerName: extracted.headerName,
                verificationMode: 'test_bypass_token',
            });
        }

        const parsedTest = decodeBase64Json(extracted.rawValue);
        if (parsedTest && parsedTest.testToken === config.testBypassToken) {
            if (!networkMatches(parsedTest.network, config)) {
                return {
                    ok: false,
                    response: build402Response(endpoint, config, {
                        reason: `Network mismatch: expected ${config.network} (${config.networkAlias}), got ${parsedTest.network}`,
                        resourceUrl,
                    }),
                };
            }
            if (parsedTest.payTo && parsedTest.payTo.toLowerCase() !== config.payToAddress.toLowerCase()) {
                return {
                    ok: false,
                    response: build402Response(endpoint, config, {
                        reason: `Recipient payTo mismatch: expected ${config.payToAddress}`,
                        resourceUrl,
                    }),
                };
            }
            if (parsedTest.amount !== undefined) {
                let providedAtomic;
                try {
                    providedAtomic = BigInt(String(parsedTest.amount));
                } catch {
                    return {
                        ok: false,
                        response: build402Response(endpoint, config, {
                            reason: 'Invalid payment amount format',
                            resourceUrl,
                        }),
                    };
                }
                if (providedAtomic < requiredAtomic) {
                    return {
                        ok: false,
                        response: build402Response(endpoint, config, {
                            reason: `Insufficient payment: required ${primaryRequirement.maxAmountRequired} atomic USDC, got ${parsedTest.amount}`,
                            resourceUrl,
                        }),
                    };
                }
            }

            const txHash = parsedTest.txHash || makeDeterministicTestTxHash(endpoint.id, extracted.rawValue);
            return buildSettledResult({
                endpoint,
                config,
                payer: parsedTest.payer || '0xTestClient000000000000000000000000000001',
                txHash,
                headerName: extracted.headerName,
                verificationMode: 'test_signed_payload',
            });
        }
    }

    // Path 2: Standard x402 Facilitator verification & on-chain settlement
    const paymentPayload = decodeBase64Json(extracted.rawValue);
    if (!paymentPayload || typeof paymentPayload !== 'object' || !paymentPayload.payload) {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: 'Invalid x402 payment payload encoding (expected base64 JSON with payload field)',
                resourceUrl,
            }),
        };
    }

    if (paymentPayload.scheme && paymentPayload.scheme !== 'exact') {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: `Unsupported payment scheme "${paymentPayload.scheme}"; only "exact" is accepted`,
                resourceUrl,
            }),
        };
    }

    if (!networkMatches(paymentPayload.network, config)) {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: `Network mismatch: expected ${config.network}, got ${paymentPayload.network}`,
                resourceUrl,
            }),
        };
    }

    const facilitatorRequestBody = JSON.stringify({
        x402Version: paymentPayload.x402Version || config.x402Version,
        paymentPayload,
        paymentRequirements: primaryRequirement,
    });

    const verifyUrl = `${config.facilitatorUrl}/verify`;
    const settleUrl = `${config.facilitatorUrl}/settle`;

    const buildFacilitatorHeaders = (targetUrl) => {
        const baseHeaders = {
            'Content-Type': 'application/json',
            Accept: 'application/json',
        };
        if (config.facilitatorAuthMode === 'cdp_jwt' && config.cdpCredentials) {
            return {
                ...baseHeaders,
                ...buildCdpAuthHeaders({
                    apiKeyId: config.cdpCredentials.apiKeyId,
                    apiKeySecret: config.cdpCredentials.apiKeySecret,
                    targetUrl,
                    method: 'POST',
                }),
            };
        }
        return baseHeaders;
    };

    try {
        const verifyResp = await fetchImpl(verifyUrl, {
            method: 'POST',
            headers: buildFacilitatorHeaders(verifyUrl),
            body: facilitatorRequestBody,
        });
        const verifyData = await verifyResp.json().catch(() => ({}));
        if (!verifyResp.ok || verifyData.isValid !== true) {
            return {
                ok: false,
                response: build402Response(endpoint, config, {
                    reason: verifyData.invalidReason || `Facilitator verification rejected (HTTP ${verifyResp.status})`,
                    resourceUrl,
                }),
            };
        }

        const settleResp = await fetchImpl(settleUrl, {
            method: 'POST',
            headers: buildFacilitatorHeaders(settleUrl),
            body: facilitatorRequestBody,
        });
        const settleData = await settleResp.json().catch(() => ({}));
        if (!settleResp.ok || settleData.success !== true) {
            return {
                ok: false,
                response: build402Response(endpoint, config, {
                    reason: settleData.errorReason || `Facilitator settlement failed (HTTP ${settleResp.status})`,
                    resourceUrl,
                }),
            };
        }

        return buildSettledResult({
            endpoint,
            config,
            payer: settleData.payer || verifyData.payer || paymentPayload.payload?.authorization?.from || null,
            txHash: settleData.transaction || settleData.txHash || null,
            headerName: extracted.headerName,
            verificationMode: 'facilitator_settled',
        });
    } catch (err) {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: `x402 facilitator unreachable: ${err.message}`,
                resourceUrl,
            }),
        };
    }
}

function buildSettledResult({ endpoint, config, payer, txHash, headerName, verificationMode }) {
    const receipt = {
        success: true,
        settled: true,
        scheme: 'exact',
        network: config.network,
        networkAlias: config.networkAlias,
        asset: config.asset,
        assetSymbol: config.assetSymbol,
        amountAtomic: endpoint.amountAtomic,
        priceUsd: endpoint.priceUsd,
        payTo: config.payToAddress,
        payer,
        transaction: txHash,
        headerUsed: headerName,
        verificationMode,
        settledAt: new Date().toISOString(),
    };

    const encodedReceipt = encodeBase64Json(receipt);
    return {
        ok: true,
        receipt,
        responseHeaders: {
            'PAYMENT-RESPONSE': encodedReceipt,
            'X-PAYMENT-RESPONSE': encodedReceipt,
        },
    };
}
