import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';

/**
 * Zero-dependency Coinbase Developer Platform (CDP) API v2 JWT authentication
 * helper for the x402 Facilitator (`https://api.cdp.coinbase.com/platform/v2/x402`).
 *
 * Implements the exact CDP JWT specification used by `@coinbase/cdp-sdk`:
 * - Supports both ECDSA P-256 PEM keys (`ES256`, IEEE P1363 signature encoding)
 *   and Ed25519 base64 64-byte keys / PEM keys (`EdDSA`).
 * - Binds each token to the exact HTTP method, host, and path via the `uris` claim.
 * - Uses only Node.js built-in `node:crypto` (zero npm dependencies).
 */

export const CDP_FACILITATOR_URL = 'https://api.cdp.coinbase.com/platform/v2/x402';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function toBase64Url(input) {
    const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
    return buf.toString('base64url');
}

function fromBase64Url(str) {
    return Buffer.from(String(str), 'base64url');
}

export function normalizeSecretString(rawSecret) {
    let s = String(rawSecret ?? '').trim();
    if (
        (s.startsWith('"') && s.endsWith('"') && s.length >= 2)
        || (s.startsWith("'") && s.endsWith("'") && s.length >= 2)
    ) {
        s = s.slice(1, -1).trim();
    }
    // Cloud dashboards (Render, Fly.io, Docker) often store PEM secrets with literal "\n"
    if (s.includes('\\n')) {
        s = s.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n');
    }
    return s;
}

/**
 * Detects and parses a Coinbase CDP private key secret.
 * Supports:
 * 1. PEM EC private keys (SEC1 `BEGIN EC PRIVATE KEY` or PKCS#8 `BEGIN PRIVATE KEY`, curve P-256 -> ES256)
 * 2. PEM Ed25519 private keys (`BEGIN PRIVATE KEY` -> EdDSA)
 * 3. Base64-encoded 64-byte Ed25519 keys (32-byte seed + 32-byte public key, standard CDP Portal format -> EdDSA)
 * 4. Base64-encoded 32-byte Ed25519 private seeds (-> EdDSA)
 */
export function parseCdpPrivateKey(rawSecret) {
    const normalized = normalizeSecretString(rawSecret);
    if (!normalized) {
        throw new Error('CDP_API_KEY_SECRET is required');
    }

    if (normalized.startsWith('-----BEGIN')) {
        let keyObject;
        try {
            keyObject = createPrivateKey({ key: normalized, format: 'pem' });
        } catch (err) {
            throw new Error(`Invalid PEM private key for CDP auth: ${err.message}`);
        }

        if (keyObject.asymmetricKeyType === 'ec') {
            const curve = keyObject.asymmetricKeyDetails?.namedCurve;
            if (curve && curve !== 'prime256v1' && curve !== 'P-256') {
                throw new Error(`Unsupported EC curve "${curve}" for CDP ES256 JWT (expected prime256v1 / P-256)`);
            }
            return { keyObject, alg: 'ES256', keyType: 'ec' };
        }

        if (keyObject.asymmetricKeyType === 'ed25519') {
            return { keyObject, alg: 'EdDSA', keyType: 'ed25519' };
        }

        throw new Error(`Unsupported PEM key type "${keyObject.asymmetricKeyType}" for CDP JWT`);
    }

    // Non-PEM: attempt base64 Ed25519 parsing (64-byte CDP standard or 32-byte seed)
    const compact = normalized.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/=_-]+$/.test(compact)) {
        throw new Error('Invalid CDP_API_KEY_SECRET format: expected PEM EC key or base64 Ed25519 key');
    }

    const standardB64 = compact.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(standardB64, 'base64');

    if (decoded.length === 64) {
        const seed = decoded.subarray(0, 32);
        const pubBytes = decoded.subarray(32, 64);
        const expectedX = pubBytes.toString('base64url');
        try {
            const keyObject = createPrivateKey({
                key: {
                    kty: 'OKP',
                    crv: 'Ed25519',
                    d: seed.toString('base64url'),
                    x: expectedX,
                },
                format: 'jwk',
            });
            const derivedJwk = createPublicKey(keyObject).export({ format: 'jwk' });
            if (derivedJwk.x !== expectedX) {
                throw new Error('Ed25519 public key bytes do not match private seed');
            }
            return { keyObject, alg: 'EdDSA', keyType: 'ed25519' };
        } catch (err) {
            throw new Error(`Invalid 64-byte base64 Ed25519 CDP key: ${err.message}`);
        }
    }

    if (decoded.length === 32) {
        try {
            const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, decoded]);
            const keyObject = createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
            return { keyObject, alg: 'EdDSA', keyType: 'ed25519' };
        } catch (err) {
            throw new Error(`Invalid 32-byte base64 Ed25519 CDP seed: ${err.message}`);
        }
    }

    throw new Error(
        `Invalid CDP_API_KEY_SECRET format (decoded ${decoded.length} bytes): must be PEM EC key (ES256) or base64 Ed25519 key (64 or 32 bytes)`
    );
}

/**
 * Generates a signed CDP API v2 JWT Bearer token.
 */
export function generateCdpJwt({
    apiKeyId,
    apiKeySecret,
    requestMethod = null,
    requestHost = null,
    requestPath = null,
    expiresIn = 120,
    nowSeconds = Math.floor(Date.now() / 1000),
    nonceHex = null,
    audience = undefined,
} = {}) {
    const keyId = String(apiKeyId ?? '').trim();
    if (!keyId) {
        throw new Error('CDP_API_KEY_ID is required');
    }

    const hasAllRequestParams = Boolean(requestMethod && requestHost && requestPath);
    const hasNoRequestParams = (requestMethod === undefined || requestMethod === null)
        && (requestHost === undefined || requestHost === null)
        && (requestPath === undefined || requestPath === null);

    if (!hasAllRequestParams && !hasNoRequestParams) {
        throw new Error('Either all request details (requestMethod, requestHost, requestPath) must be provided, or none');
    }

    const { keyObject, alg } = parseCdpPrivateKey(apiKeySecret);
    const iat = Math.floor(Number(nowSeconds));
    const ttl = Number(expiresIn) || 120;
    const nonce = nonceHex || randomBytes(16).toString('hex');

    const header = {
        alg,
        kid: keyId,
        typ: 'JWT',
        nonce,
    };

    const payload = {
        sub: keyId,
        iss: 'cdp',
        iat,
        nbf: iat,
        exp: iat + ttl,
    };

    if (audience !== undefined) {
        payload.aud = audience;
    }

    if (hasAllRequestParams) {
        const normalizedPath = String(requestPath).startsWith('/') ? String(requestPath) : `/${requestPath}`;
        payload.uris = [`${String(requestMethod).toUpperCase()} ${requestHost}${normalizedPath}`];
    }

    const encodedHeader = toBase64Url(JSON.stringify(header));
    const encodedPayload = toBase64Url(JSON.stringify(payload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    let signature;
    if (alg === 'ES256') {
        signature = sign('sha256', Buffer.from(signingInput, 'utf8'), {
            key: keyObject,
            dsaEncoding: 'ieee-p1363',
        });
    } else if (alg === 'EdDSA') {
        signature = sign(null, Buffer.from(signingInput, 'utf8'), keyObject);
    } else {
        throw new Error(`Unsupported JWT signing algorithm: ${alg}`);
    }

    return `${signingInput}.${toBase64Url(signature)}`;
}

/**
 * Builds the `Authorization: Bearer <jwt>` header for a specific facilitator URL and HTTP method.
 */
export function buildCdpAuthHeaders({
    apiKeyId,
    apiKeySecret,
    targetUrl,
    method = 'POST',
    expiresIn = 120,
    nowSeconds = Math.floor(Date.now() / 1000),
    nonceHex = null,
}) {
    let parsed;
    try {
        parsed = new URL(targetUrl);
    } catch {
        throw new Error(`Invalid CDP target URL "${targetUrl}"`);
    }

    const token = generateCdpJwt({
        apiKeyId,
        apiKeySecret,
        requestMethod: String(method).toUpperCase(),
        requestHost: parsed.host,
        requestPath: parsed.pathname,
        expiresIn,
        nowSeconds,
        nonceHex,
    });

    return {
        Authorization: `Bearer ${token}`,
    };
}

/**
 * Verifies a CDP JWT's cryptographic signature and timestamps using a public KeyObject,
 * PEM public key, or CDP private key secret (derives public key automatically).
 */
export function verifyCdpJwt(token, publicKeyOrSecret, { nowSeconds = Math.floor(Date.now() / 1000) } = {}) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) {
        return { valid: false, error: 'Malformed JWT (expected 3 segments)' };
    }

    let header;
    let payload;
    try {
        header = JSON.parse(fromBase64Url(parts[0]).toString('utf8'));
        payload = JSON.parse(fromBase64Url(parts[1]).toString('utf8'));
    } catch (err) {
        return { valid: false, error: `Invalid JWT JSON encoding: ${err.message}` };
    }

    const sigBuf = fromBase64Url(parts[2]);
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');

    let publicKey;
    try {
        if (typeof publicKeyOrSecret === 'string') {
            const norm = normalizeSecretString(publicKeyOrSecret);
            if (norm.startsWith('-----BEGIN PUBLIC KEY')) {
                publicKey = createPublicKey({ key: norm, format: 'pem' });
            } else {
                const { keyObject } = parseCdpPrivateKey(norm);
                publicKey = createPublicKey(keyObject);
            }
        } else if (publicKeyOrSecret && publicKeyOrSecret.type === 'private') {
            publicKey = createPublicKey(publicKeyOrSecret);
        } else {
            publicKey = publicKeyOrSecret;
        }
    } catch (err) {
        return { valid: false, header, payload, error: `Invalid verification key: ${err.message}` };
    }

    let sigValid = false;
    if (header.alg === 'ES256') {
        sigValid = verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    } else if (header.alg === 'EdDSA') {
        sigValid = verify(null, signingInput, publicKey, sigBuf);
    } else {
        return { valid: false, header, payload, error: `Unsupported JWT alg "${header.alg}"` };
    }

    if (!sigValid) {
        return { valid: false, header, payload, error: 'Cryptographic signature verification failed' };
    }

    if (typeof payload.nbf === 'number' && nowSeconds < payload.nbf) {
        return { valid: false, header, payload, error: 'JWT is not yet valid (nbf)' };
    }
    if (typeof payload.exp === 'number' && nowSeconds >= payload.exp) {
        return { valid: false, header, payload, error: 'JWT has expired (exp)' };
    }

    return { valid: true, header, payload };
}
