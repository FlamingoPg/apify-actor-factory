import { createX402RequestHandler } from '../src/x402_gateway/server.js';

/**
 * Zero-dependency Vercel Serverless Node.js adapter for the x402 USDC MCP Gateway.
 *
 * Delegates every incoming Vercel (req, res) invocation to the canonical x402 gateway
 * request handler in `src/x402_gateway/server.js`:
 * - Supports both Vercel pre-parsed `req.body` (object, string, Buffer, lazy getter)
 *   and raw streaming Node.js `IncomingMessage` requests.
 * - Defaults public base URL to `https://<x-forwarded-host or host>` when
 *   `X402_PUBLIC_BASE_URL` is omitted.
 * - Preserves full compatibility with PayAI mainnet facilitator
 *   (`https://facilitator.payai.network`, zero auth) and Coinbase CDP JWT facilitator
 *   (`https://api.cdp.coinbase.com/platform/v2/x402`).
 */
export function createVercelHandler(options = {}) {
    const { handler } = createX402RequestHandler({
        defaultProtocol: 'https',
        ...options,
    });

    return async function vercelX402Handler(req, res) {
        return handler(req, res);
    };
}

export default async function handler(req, res) {
    const vercelHandler = createVercelHandler();
    return vercelHandler(req, res);
}
