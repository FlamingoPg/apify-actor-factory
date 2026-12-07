import { createHash } from 'node:crypto';
import { buildCdpAuthHeaders } from './cdp_auth.js';

/**
 * Standard HTTP 402 Payment Required middleware implementing the x402 protocol
 * (canonical x402 v2 `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`
 * with backward-compatible x402 v1 `X-PAYMENT` / `X-PAYMENT-RESPONSE` support).
 */

export const CANONICAL_X402_V2_ACCEPT_KEYS = Object.freeze([
    'scheme',
    'network',
    'amount',
    'asset',
    'payTo',
    'maxTimeoutSeconds',
    'extra',
]);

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

/**
 * Build a strictly canonical x402 v2 `accepts` entry containing ONLY standard
 * x402 v2 fields so standard clients (`@x402/fetch`, `@x402/axios`) and strict
 * facilitators (PayAI, Coinbase CDP) match `paymentRequirements` cleanly.
 */
export function buildCanonicalAcceptEntry(endpoint, config) {
    const accept = {
        scheme: 'exact',
        network: config.network,
        amount: String(endpoint.amountAtomic),
        asset: config.asset,
        payTo: config.payToAddress,
        maxTimeoutSeconds: config.maxTimeoutSeconds,
    };

    if (config.eip712Domain) {
        accept.extra = {
            name: config.eip712Domain.name,
            version: config.eip712Domain.version,
        };
    }

    return accept;
}

/**
 * Build legacy x402 v1 paymentRequirements ONLY when verifying a v1 client payload.
 */
function buildLegacyV1Requirements(endpoint, config, resourceUrl) {
    const resolvedUrl = resourceUrl || `${config.publicBaseUrl}${endpoint.path}`;
    return {
        scheme: 'exact',
        network: config.networkAlias || config.network,
        maxAmountRequired: String(endpoint.amountAtomic),
        resource: resolvedUrl,
        description: endpoint.description,
        mimeType: 'application/json',
        payTo: config.payToAddress,
        maxTimeoutSeconds: config.maxTimeoutSeconds,
        asset: config.asset,
        ...(config.eip712Domain ? {
            extra: {
                name: config.eip712Domain.name,
                version: config.eip712Domain.version,
            },
        } : {}),
    };
}

/**
 * Build top-level x402 v2 Bazaar discovery extension (`extensions.bazaar`)
 * with concrete working JSON example input (`info.input.body`) and JSON Schema.
 */
export function buildBazaarExtension(endpoint) {
    const exampleBody = endpoint.exampleInput && typeof endpoint.exampleInput === 'object'
        ? endpoint.exampleInput
        : {};
    const bodySchema = endpoint.inputSchema && typeof endpoint.inputSchema === 'object'
        ? endpoint.inputSchema
        : { type: 'object' };

    return {
        info: {
            input: {
                type: 'http',
                method: 'POST',
                bodyType: 'json',
                body: exampleBody,
            },
            output: {
                type: 'json',
            },
        },
        schema: {
            $schema: 'https://json-schema.org/draft/2020-12/schema',
            type: 'object',
            properties: {
                input: {
                    type: 'object',
                    properties: {
                        type: { type: 'string', const: 'http' },
                        method: { type: 'string', enum: ['POST'] },
                        bodyType: { type: 'string', enum: ['json'] },
                        body: bodySchema,
                    },
                    required: ['type', 'method', 'bodyType', 'body'],
                },
                output: {
                    type: 'object',
                    properties: {
                        type: { type: 'string', const: 'json' },
                        example: { type: 'object' },
                    },
                },
            },
            required: ['input'],
        },
    };
}

export function buildPaymentRequirements(endpoint, config, resourceUrl = null) {
    const resolvedUrl = resourceUrl || `${config.publicBaseUrl}${endpoint.path}`;
    const acceptEntry = buildCanonicalAcceptEntry(endpoint, config);

    return {
        x402Version: config.x402Version,
        error: 'Payment Required',
        resource: {
            url: resolvedUrl,
            description: endpoint.description,
            mimeType: 'application/json',
        },
        accepts: [acceptEntry],
        extensions: {
            bazaar: buildBazaarExtension(endpoint),
        },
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

function addressesMatch(claimed, expected) {
    if (!claimed || !expected) return false;
    const a = String(claimed).trim();
    const b = String(expected).trim();
    // Case-insensitive for EVM hex addresses; exact for base58 (Solana)
    if (a.startsWith('0x') && b.startsWith('0x')) {
        return a.toLowerCase() === b.toLowerCase();
    }
    return a === b;
}

/**
 * Validate a client's echoed x402 v2 `paymentPayload.accepted` object against our
 * canonical route requirements using ONLY the standard x402 v2 fields
 * (`scheme`, `network`, `amount`, `asset`, `payTo`, `maxTimeoutSeconds`, `extra.name`, `extra.version`).
 */
export function validateAcceptedRequirements(claimedAccepted, expectedAccept, config) {
    if (!claimedAccepted || typeof claimedAccepted !== 'object') {
        return { ok: true };
    }

    if (claimedAccepted.scheme !== undefined && claimedAccepted.scheme !== expectedAccept.scheme) {
        return {
            ok: false,
            reason: `Unsupported payment scheme "${claimedAccepted.scheme}"; only "${expectedAccept.scheme}" is accepted`,
        };
    }

    if (claimedAccepted.network !== undefined && !networkMatches(claimedAccepted.network, config)) {
        return {
            ok: false,
            reason: `Network mismatch: expected ${config.network}, got ${claimedAccepted.network}`,
        };
    }

    const claimedAmountRaw = claimedAccepted.amount ?? claimedAccepted.maxAmountRequired;
    if (claimedAmountRaw !== undefined) {
        let claimedAtomic;
        try {
            claimedAtomic = BigInt(String(claimedAmountRaw));
        } catch {
            return { ok: false, reason: 'Invalid payment amount format in accepted requirements' };
        }
        const requiredAtomic = BigInt(expectedAccept.amount);
        if (claimedAtomic < requiredAtomic) {
            return {
                ok: false,
                reason: `Insufficient payment: required ${expectedAccept.amount} atomic USDC, got ${claimedAmountRaw}`,
            };
        }
    }

    if (claimedAccepted.asset !== undefined && !addressesMatch(claimedAccepted.asset, expectedAccept.asset)) {
        return {
            ok: false,
            reason: `Asset mismatch: expected ${expectedAccept.asset}, got ${claimedAccepted.asset}`,
        };
    }

    if (claimedAccepted.payTo !== undefined && !addressesMatch(claimedAccepted.payTo, expectedAccept.payTo)) {
        return {
            ok: false,
            reason: `Recipient payTo mismatch: expected ${expectedAccept.payTo}, got ${claimedAccepted.payTo}`,
        };
    }

    if (claimedAccepted.maxTimeoutSeconds !== undefined) {
        const timeoutNum = Number(claimedAccepted.maxTimeoutSeconds);
        if (!Number.isFinite(timeoutNum) || timeoutNum <= 0) {
            return { ok: false, reason: 'Invalid maxTimeoutSeconds in accepted requirements' };
        }
    }

    if (expectedAccept.extra && claimedAccepted.extra && typeof claimedAccepted.extra === 'object') {
        if (
            claimedAccepted.extra.name !== undefined
            && expectedAccept.extra.name !== undefined
            && claimedAccepted.extra.name !== expectedAccept.extra.name
        ) {
            return {
                ok: false,
                reason: `EIP-712 domain name mismatch: expected "${expectedAccept.extra.name}", got "${claimedAccepted.extra.name}"`,
            };
        }
        if (
            claimedAccepted.extra.version !== undefined
            && expectedAccept.extra.version !== undefined
            && String(claimedAccepted.extra.version) !== String(expectedAccept.extra.version)
        ) {
            return {
                ok: false,
                reason: `EIP-712 domain version mismatch: expected "${expectedAccept.extra.version}", got "${claimedAccepted.extra.version}"`,
            };
        }
    }

    return { ok: true };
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
    const requiredAtomic = BigInt(primaryRequirement.amount);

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
            if (parsedTest.payTo && !addressesMatch(parsedTest.payTo, config.payToAddress)) {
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
                            reason: `Insufficient payment: required ${primaryRequirement.amount} atomic USDC, got ${parsedTest.amount}`,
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

    const claimedScheme = paymentPayload.accepted?.scheme ?? paymentPayload.scheme;
    if (claimedScheme && claimedScheme !== 'exact') {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: `Unsupported payment scheme "${claimedScheme}"; only "exact" is accepted`,
                resourceUrl,
            }),
        };
    }

    const claimedNetwork = paymentPayload.accepted?.network ?? paymentPayload.network;
    if (!networkMatches(claimedNetwork, config)) {
        return {
            ok: false,
            response: build402Response(endpoint, config, {
                reason: `Network mismatch: expected ${config.network}, got ${claimedNetwork}`,
                resourceUrl,
            }),
        };
    }

    // Validate echoed v2 `accepted` requirements strictly on standard x402 v2 fields only
    if (paymentPayload.accepted) {
        const acceptedCheck = validateAcceptedRequirements(paymentPayload.accepted, primaryRequirement, config);
        if (!acceptedCheck.ok) {
            return {
                ok: false,
                response: build402Response(endpoint, config, {
                    reason: acceptedCheck.reason,
                    resourceUrl,
                }),
            };
        }
    }

    const effectiveVersion = paymentPayload.x402Version === 1 ? 1 : config.x402Version;
    const facilitatorRequirements = effectiveVersion === 1
        ? buildLegacyV1Requirements(endpoint, config, resourceUrl)
        : primaryRequirement;

    const facilitatorRequestBody = JSON.stringify({
        x402Version: effectiveVersion,
        paymentPayload,
        paymentRequirements: facilitatorRequirements,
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
