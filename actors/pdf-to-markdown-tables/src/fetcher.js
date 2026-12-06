import { assertSafePublicUrl, SsrfError } from './ssrf.js';

export class PdfFetchError extends Error {
    constructor(message, code = 'FETCH_ERROR', statusCode = null) {
        super(message);
        this.name = 'PdfFetchError';
        this.code = code;
        this.statusCode = statusCode;
    }
}

const PDF_MAGIC_BYTES = [0x25, 0x50, 0x44, 0x46, 0x2d]; // %PDF-
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Validate that a byte buffer starts with the PDF magic signature `%PDF-`
 * (allowing at most 16 leading whitespace/UTF-8 BOM bytes).
 */
export function hasPdfMagicHeader(bytes) {
    if (!bytes || bytes.byteLength < PDF_MAGIC_BYTES.length) return false;
    let offset = 0;
    // Skip UTF-8 BOM if present
    if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
        offset = 3;
    }
    // Skip up to 16 bytes of ASCII whitespace
    const maxOffset = Math.min(bytes.byteLength - PDF_MAGIC_BYTES.length, offset + 16);
    while (offset < maxOffset) {
        const b = bytes[offset];
        if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
            offset += 1;
        } else {
            break;
        }
    }
    if (offset + PDF_MAGIC_BYTES.length > bytes.byteLength) return false;
    for (let i = 0; i < PDF_MAGIC_BYTES.length; i += 1) {
        if (bytes[offset + i] !== PDF_MAGIC_BYTES[i]) return false;
    }
    return true;
}

/**
 * Determine whether the initial prefix of a stream is already definitively NOT a PDF
 * so we can abort early without downloading an entire HTML page or binary file.
 */
function isPrefixDefinitivelyInvalidPdf(prefixBytes) {
    if (!prefixBytes || prefixBytes.byteLength === 0) return false;
    let offset = 0;
    if (prefixBytes.byteLength >= 3 && prefixBytes[0] === 0xef && prefixBytes[1] === 0xbb && prefixBytes[2] === 0xbf) {
        offset = 3;
    }
    while (offset < prefixBytes.byteLength && offset < 19) {
        const b = prefixBytes[offset];
        if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
            offset += 1;
        } else {
            break;
        }
    }
    // If more than 16 bytes of pure whitespace with no %PDF-
    if (offset >= 19 && offset === prefixBytes.byteLength) return true;
    const remaining = prefixBytes.byteLength - offset;
    const checkLen = Math.min(remaining, PDF_MAGIC_BYTES.length);
    for (let i = 0; i < checkLen; i += 1) {
        if (prefixBytes[offset + i] !== PDF_MAGIC_BYTES[i]) {
            return true;
        }
    }
    return false;
}

function sanitizeFilename(name, fallback = 'document.pdf') {
    const cleaned = String(name || '')
        .replace(/[\r\n]/g, '')
        .replace(/[\\/:"*?<>|]+/g, '_')
        .trim();
    if (!cleaned) return fallback;
    return /\.pdf$/i.test(cleaned) ? cleaned : `${cleaned}.pdf`;
}

export function extractFilename(urlString, contentDisposition = null) {
    if (contentDisposition && typeof contentDisposition === 'string') {
        const utf8Match = contentDisposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
        if (utf8Match?.[1]) {
            try {
                return sanitizeFilename(decodeURIComponent(utf8Match[1].trim()));
            } catch {
                return sanitizeFilename(utf8Match[1].trim());
            }
        }
        const basicMatch = contentDisposition.match(/filename\s*=\s*"?([^";]+)"?/i);
        if (basicMatch?.[1]) {
            return sanitizeFilename(basicMatch[1].trim());
        }
    }

    try {
        const parsed = new URL(urlString);
        const segments = parsed.pathname.split('/').filter(Boolean);
        if (segments.length > 0) {
            const last = decodeURIComponent(segments[segments.length - 1]);
            if (last && last !== '.' && last !== '..') {
                return sanitizeFilename(last);
            }
        }
    } catch {
        // Fallback below
    }

    return 'document.pdf';
}

function concatUint8Arrays(chunks, totalLength) {
    const out = new Uint8Array(totalLength);
    let offset = 0;
    for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.byteLength;
    }
    return out;
}

/**
 * Stream-read response body while enforcing maxBytes and validating `%PDF-` magic header early.
 */
async function readPdfStreamWithGuardrails(response, maxBytes) {
    if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        const chunks = [];
        let totalBytes = 0;
        let magicVerified = false;

        try {
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
                if (chunk.byteLength === 0) continue;

                totalBytes += chunk.byteLength;
                if (totalBytes > maxBytes) {
                    await reader.cancel().catch(() => {});
                    throw new PdfFetchError(
                        `PDF exceeds maximum allowed size of ${(maxBytes / (1024 * 1024)).toFixed(2)} MB.`,
                        'FILE_TOO_LARGE'
                    );
                }

                chunks.push(chunk);

                if (!magicVerified) {
                    const head = chunks.length === 1
                        ? chunk.subarray(0, Math.min(chunk.byteLength, 32))
                        : concatUint8Arrays(chunks, totalBytes).subarray(0, Math.min(totalBytes, 32));
                    if (isPrefixDefinitivelyInvalidPdf(head)) {
                        await reader.cancel().catch(() => {});
                        throw new PdfFetchError(
                            'Downloaded content does not start with a valid %PDF- magic header.',
                            'INVALID_PDF_MAGIC'
                        );
                    }
                    if (hasPdfMagicHeader(head)) {
                        magicVerified = true;
                    }
                }
            }
        } finally {
            try {
                reader.releaseLock();
            } catch {
                // Ignore lock release errors
            }
        }

        const fullBuffer = concatUint8Arrays(chunks, totalBytes);
        if (!hasPdfMagicHeader(fullBuffer)) {
            throw new PdfFetchError(
                'Downloaded content does not start with a valid %PDF- magic header.',
                'INVALID_PDF_MAGIC'
            );
        }
        return fullBuffer;
    }

    // Fallback for mocked Response objects without ReadableStream body
    const arrBuf = await response.arrayBuffer();
    const bytes = new Uint8Array(arrBuf);
    if (bytes.byteLength > maxBytes) {
        throw new PdfFetchError(
            `PDF exceeds maximum allowed size of ${(maxBytes / (1024 * 1024)).toFixed(2)} MB.`,
            'FILE_TOO_LARGE'
        );
    }
    if (!hasPdfMagicHeader(bytes)) {
        throw new PdfFetchError(
            'Downloaded content does not start with a valid %PDF- magic header.',
            'INVALID_PDF_MAGIC'
        );
    }
    return bytes;
}

/**
 * Fetch a PDF from a public HTTP/HTTPS URL with:
 * - Strict SSRF checks on initial URL and every redirect hop
 * - Content-Length and streaming size enforcement before buffering
 * - Early %PDF- magic header verification
 * - Configurable request timeout
 */
export async function fetchPdfFromUrl(
    rawUrl,
    {
        maxFileSizeMb = 25,
        timeoutMs = 30000,
        maxRedirects = 5,
        fetchImpl = fetch,
        lookupImpl = undefined,
    } = {}
) {
    const maxBytes = Math.max(1, Number(maxFileSizeMb) || 25) * 1024 * 1024;
    let currentUrl = String(rawUrl || '').trim();

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        try {
            await assertSafePublicUrl(currentUrl, lookupImpl ? { lookupImpl } : {});
        } catch (err) {
            if (err instanceof SsrfError) {
                throw new PdfFetchError(err.message, err.code);
            }
            throw err;
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(new Error(`Timeout after ${timeoutMs}ms`)), timeoutMs);

        let response;
        try {
            response = await fetchImpl(currentUrl, {
                method: 'GET',
                redirect: 'manual',
                signal: controller.signal,
                headers: {
                    'User-Agent': 'ApifyPdfToMarkdown/1.0 (+https://apify.com)',
                    'Accept': 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.1',
                },
            });
        } catch (err) {
            clearTimeout(timer);
            const isTimeout = err?.name === 'AbortError' || /timeout/i.test(String(err?.message || ''));
            throw new PdfFetchError(
                isTimeout ? `Timed out fetching PDF after ${timeoutMs}ms: ${currentUrl}` : `Network error fetching PDF: ${err.message}`,
                isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR'
            );
        }

        if (REDIRECT_STATUSES.has(response.status)) {
            clearTimeout(timer);
            const location = response.headers?.get?.('location');
            if (response.body?.cancel) {
                await response.body.cancel().catch(() => {});
            }
            if (!location) {
                throw new PdfFetchError(
                    `Redirect status ${response.status} without Location header.`,
                    'HTTP_ERROR',
                    response.status
                );
            }
            if (hop >= maxRedirects) {
                throw new PdfFetchError(
                    `Exceeded maximum redirects (${maxRedirects}) for ${rawUrl}`,
                    'TOO_MANY_REDIRECTS',
                    response.status
                );
            }
            currentUrl = new URL(location, currentUrl).toString();
            continue;
        }

        if (!response.ok) {
            clearTimeout(timer);
            if (response.body?.cancel) {
                await response.body.cancel().catch(() => {});
            }
            throw new PdfFetchError(
                `HTTP ${response.status} ${response.statusText || ''} while fetching ${currentUrl}`.trim(),
                'HTTP_ERROR',
                response.status
            );
        }

        const contentLengthHeader = response.headers?.get?.('content-length');
        if (contentLengthHeader) {
            const declaredBytes = Number(contentLengthHeader);
            if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
                clearTimeout(timer);
                if (response.body?.cancel) {
                    await response.body.cancel().catch(() => {});
                }
                throw new PdfFetchError(
                    `Declared Content-Length (${(declaredBytes / (1024 * 1024)).toFixed(2)} MB) exceeds maxFileSizeMb (${maxFileSizeMb} MB).`,
                    'FILE_TOO_LARGE'
                );
            }
        }

        try {
            const buffer = await readPdfStreamWithGuardrails(response, maxBytes);
            const contentDisposition = response.headers?.get?.('content-disposition') || null;
            const filename = extractFilename(currentUrl, contentDisposition);
            return {
                sourceUrl: rawUrl,
                finalUrl: currentUrl,
                filename,
                buffer,
                byteLength: buffer.byteLength,
            };
        } finally {
            clearTimeout(timer);
        }
    }

    throw new PdfFetchError(`Exceeded maximum redirects (${maxRedirects}) for ${rawUrl}`, 'TOO_MANY_REDIRECTS');
}

/**
 * Decode and validate an inline base64-encoded PDF object `{ filename, base64 }`.
 */
export function decodeInlineBase64Pdf(entry, { maxFileSizeMb = 25 } = {}) {
    if (!entry || typeof entry !== 'object') {
        throw new PdfFetchError('Inline PDF entry must be an object with { filename, base64 }.', 'INVALID_BASE64');
    }
    const filename = sanitizeFilename(entry.filename, 'inline-document.pdf');
    const rawBase64 = typeof entry.base64 === 'string' ? entry.base64.trim() : '';
    if (!rawBase64) {
        throw new PdfFetchError(`Inline PDF "${filename}" is missing base64 content.`, 'INVALID_BASE64');
    }

    const stripped = rawBase64.replace(/^data:[^;]+;base64,/i, '').replace(/\s+/g, '');
    if (!stripped || !/^[A-Za-z0-9+/=]+$/.test(stripped)) {
        throw new PdfFetchError(`Inline PDF "${filename}" contains invalid base64 characters.`, 'INVALID_BASE64');
    }

    const maxBytes = Math.max(1, Number(maxFileSizeMb) || 25) * 1024 * 1024;
    const padding = stripped.endsWith('==') ? 2 : (stripped.endsWith('=') ? 1 : 0);
    const estimatedBytes = Math.floor((stripped.length * 3) / 4) - padding;
    if (estimatedBytes > maxBytes) {
        throw new PdfFetchError(
            `Inline PDF "${filename}" (${(estimatedBytes / (1024 * 1024)).toFixed(2)} MB) exceeds maxFileSizeMb (${maxFileSizeMb} MB).`,
            'FILE_TOO_LARGE'
        );
    }

    const nodeBuf = Buffer.from(stripped, 'base64');
    const bytes = new Uint8Array(nodeBuf.buffer, nodeBuf.byteOffset, nodeBuf.byteLength);
    if (bytes.byteLength > maxBytes) {
        throw new PdfFetchError(
            `Inline PDF "${filename}" exceeds maxFileSizeMb (${maxFileSizeMb} MB).`,
            'FILE_TOO_LARGE'
        );
    }
    if (!hasPdfMagicHeader(bytes)) {
        throw new PdfFetchError(
            `Inline PDF "${filename}" does not start with a valid %PDF- magic header.`,
            'INVALID_PDF_MAGIC'
        );
    }

    return {
        sourceUrl: `inline://${filename}`,
        finalUrl: null,
        filename,
        buffer: bytes,
        byteLength: bytes.byteLength,
    };
}
