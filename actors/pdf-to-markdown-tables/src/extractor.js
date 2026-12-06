import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import * as pdfjsLib from 'pdfjs-dist/legacy/build/pdf.mjs';
import { fetchPdfFromUrl, decodeInlineBase64Pdf } from './fetcher.js';
import { normalizePageTextItems, parsePdfDate, reconstructDocumentLayout } from './layout.js';
import { buildRagChunks, estimateTokens } from './chunker.js';

const require = createRequire(import.meta.url);

let cachedStandardFontDataUrl = null;
function getStandardFontDataUrl() {
    if (cachedStandardFontDataUrl !== null) return cachedStandardFontDataUrl;
    try {
        const pkgJsonPath = require.resolve('pdfjs-dist/package.json');
        const fontsDir = join(dirname(pkgJsonPath), 'standard_fonts');
        const url = pathToFileURL(fontsDir).href;
        cachedStandardFontDataUrl = url.endsWith('/') ? url : `${url}/`;
    } catch {
        cachedStandardFontDataUrl = undefined;
    }
    return cachedStandardFontDataUrl;
}

function cleanMetaString(val) {
    if (typeof val !== 'string') return null;
    const cleaned = val.replace(/\u0000/g, '').trim();
    return cleaned || null;
}

/**
 * Extract Markdown, structured tables, metadata, and RAG chunks from a PDF byte buffer.
 */
export async function extractPdfBuffer(
    pdfBytes,
    {
        sourceUrl = 'inline://document.pdf',
        filename = 'document.pdf',
        maxPages = 100,
        extractTables = true,
        chunkSizeChars = 1500,
        chunkOverlapChars = 150,
        includePageBreakdown = true,
    } = {}
) {
    // Copy Uint8Array because pdfjs-dist may detach underlying ArrayBuffer on worker transfer
    const dataCopy = new Uint8Array(pdfBytes.byteLength);
    dataCopy.set(pdfBytes);

    const standardFontDataUrl = getStandardFontDataUrl();
    const loadingTask = pdfjsLib.getDocument({
        data: dataCopy,
        useSystemFonts: true,
        disableFontFace: true,
        isEvalSupported: false,
        verbosity: pdfjsLib.VerbosityLevel?.ERRORS ?? 0,
        ...(standardFontDataUrl ? { standardFontDataUrl } : {}),
    });

    const pdfDoc = await loadingTask.promise;
    try {
        const pageCount = pdfDoc.numPages || 0;
        const safeMaxPages = Math.max(1, Math.floor(Number(maxPages) || 100));
        const processedPages = Math.min(pageCount, safeMaxPages);

        const metadataResult = await pdfDoc.getMetadata().catch(() => null);
        const info = metadataResult?.info || {};
        const metaTitle = cleanMetaString(info.Title);
        const author = cleanMetaString(info.Author);
        const creationDate = parsePdfDate(cleanMetaString(info.CreationDate));

        const rawPageModels = [];
        for (let pageNum = 1; pageNum <= processedPages; pageNum += 1) {
            const page = await pdfDoc.getPage(pageNum);
            try {
                const viewport = page.getViewport({ scale: 1 });
                const textContent = await page.getTextContent({ includeMarkedContent: false });
                const normalized = normalizePageTextItems(textContent, viewport.width, viewport.height);
                rawPageModels.push({
                    pageNumber: pageNum,
                    ...normalized,
                });
            } finally {
                page.cleanup();
            }
        }

        const layout = reconstructDocumentLayout(rawPageModels, { extractTables });
        const chunks = buildRagChunks(layout.pages, {
            chunkSizeChars,
            chunkOverlapChars,
        });

        const wordCount = layout.plainText
            ? layout.plainText.split(/\s+/).filter(Boolean).length
            : 0;
        const estimatedTokens = estimateTokens(layout.markdown);
        const extractedAt = new Date().toISOString();

        const record = {
            status: 'ok',
            sourceUrl,
            filename,
            pageCount,
            processedPages,
            title: metaTitle || layout.inferredTitle || null,
            author,
            creationDate,
            markdown: layout.markdown,
            plainText: layout.plainText,
            tables: layout.tables,
            tableCount: layout.tables.length,
            chunks,
            ...(includePageBreakdown ? { pages: layout.pages } : {}),
            wordCount,
            estimatedTokens,
            extractedAt,
        };

        return record;
    } finally {
        await pdfDoc.destroy().catch(() => {});
    }
}

export function normalizeActorInput(rawInput = {}) {
    const input = rawInput && typeof rawInput === 'object' ? rawInput : {};
    const pdfUrls = Array.isArray(input.pdfUrls)
        ? input.pdfUrls.filter((u) => typeof u === 'string' && u.trim().length > 0).map((u) => u.trim())
        : [];
    const inlineBase64Pdfs = Array.isArray(input.inlineBase64Pdfs)
        ? input.inlineBase64Pdfs.filter((entry) => entry && typeof entry === 'object')
        : [];

    const maxFileSizeMb = Math.min(100, Math.max(0.001, Number(input.maxFileSizeMb ?? 25) || 25));
    const maxPages = Math.min(1000, Math.max(1, Math.floor(Number(input.maxPages ?? 100) || 100)));
    const extractTables = input.extractTables !== false;
    const chunkSizeChars = Math.min(32000, Math.max(100, Math.floor(Number(input.chunkSizeChars ?? 1500) || 1500)));
    const chunkOverlapChars = Math.min(
        Math.floor(chunkSizeChars * 0.5),
        Math.max(0, Math.floor(Number(input.chunkOverlapChars ?? 150) || 0))
    );
    const includePageBreakdown = input.includePageBreakdown !== false;
    const concurrency = Math.min(16, Math.max(1, Math.floor(Number(input.concurrency ?? 4) || 4)));
    const timeoutMs = Math.min(120000, Math.max(1000, Math.floor(Number(input.timeoutMs ?? 30000) || 30000)));

    return {
        pdfUrls,
        inlineBase64Pdfs,
        maxFileSizeMb,
        maxPages,
        extractTables,
        chunkSizeChars,
        chunkOverlapChars,
        includePageBreakdown,
        concurrency,
        timeoutMs,
    };
}

/**
 * Process a batch of PDF URLs and inline base64 PDFs with bounded concurrency.
 * Calls `onResult(record)` for each completed item (success or error) and
 * `onPdfExtracted(record)` ONLY for successful extractions (for PPE billing).
 */
export async function runPdfExtractionBatch(
    rawInput,
    {
        fetchImpl = fetch,
        lookupImpl = undefined,
        onResult = null,
        onPdfExtracted = null,
        shouldStop = null,
    } = {}
) {
    const config = normalizeActorInput(rawInput);

    const jobs = [];
    for (const url of config.pdfUrls) {
        jobs.push({ kind: 'url', url });
    }
    for (const entry of config.inlineBase64Pdfs) {
        jobs.push({ kind: 'inline', entry });
    }

    const results = new Array(jobs.length);
    let nextIndex = 0;
    let stopRequested = false;

    async function worker() {
        while (true) {
            if (stopRequested || (shouldStop && shouldStop())) return;
            const currentIdx = nextIndex;
            if (currentIdx >= jobs.length) return;
            nextIndex += 1;

            const job = jobs[currentIdx];
            let record;

            try {
                let fetched;
                if (job.kind === 'url') {
                    fetched = await fetchPdfFromUrl(job.url, {
                        maxFileSizeMb: config.maxFileSizeMb,
                        timeoutMs: config.timeoutMs,
                        fetchImpl,
                        lookupImpl,
                    });
                } else {
                    fetched = decodeInlineBase64Pdf(job.entry, {
                        maxFileSizeMb: config.maxFileSizeMb,
                    });
                }

                record = await extractPdfBuffer(fetched.buffer, {
                    sourceUrl: fetched.sourceUrl,
                    filename: fetched.filename,
                    maxPages: config.maxPages,
                    extractTables: config.extractTables,
                    chunkSizeChars: config.chunkSizeChars,
                    chunkOverlapChars: config.chunkOverlapChars,
                    includePageBreakdown: config.includePageBreakdown,
                });

                if (onPdfExtracted) {
                    const chargeInfo = await onPdfExtracted(record);
                    if (chargeInfo?.eventChargeLimitReached) {
                        stopRequested = true;
                    }
                }
            } catch (err) {
                const sourceUrl = job.kind === 'url'
                    ? job.url
                    : `inline://${job.entry?.filename || 'inline-document.pdf'}`;
                const filename = job.kind === 'url'
                    ? (job.url.split('/').filter(Boolean).pop() || 'document.pdf')
                    : (job.entry?.filename || 'inline-document.pdf');
                record = {
                    status: 'error',
                    sourceUrl,
                    filename,
                    errorCode: err?.code || 'EXTRACTION_ERROR',
                    error: err?.message || String(err),
                    pageCount: 0,
                    processedPages: 0,
                    title: null,
                    author: null,
                    creationDate: null,
                    markdown: '',
                    plainText: '',
                    tables: [],
                    tableCount: 0,
                    chunks: [],
                    ...(config.includePageBreakdown ? { pages: [] } : {}),
                    wordCount: 0,
                    estimatedTokens: 0,
                    extractedAt: new Date().toISOString(),
                };
            }

            results[currentIdx] = record;
            if (onResult) {
                await onResult(record);
            }
        }
    }

    const workerCount = Math.min(config.concurrency, Math.max(1, jobs.length));
    const workers = [];
    for (let w = 0; w < workerCount; w += 1) {
        workers.push(worker());
    }
    await Promise.all(workers);

    const finalized = results.filter(Boolean);
    const succeeded = finalized.filter((r) => r.status === 'ok');
    const failed = finalized.filter((r) => r.status !== 'ok');

    return {
        results: finalized,
        summary: {
            totalRequested: jobs.length,
            totalProcessed: finalized.length,
            succeededCount: succeeded.length,
            failedCount: failed.length,
            totalPagesProcessed: succeeded.reduce((s, r) => s + r.processedPages, 0),
            totalTablesExtracted: succeeded.reduce((s, r) => s + r.tableCount, 0),
            totalChunksGenerated: succeeded.reduce((s, r) => s + r.chunks.length, 0),
            totalEstimatedTokens: succeeded.reduce((s, r) => s + r.estimatedTokens, 0),
            stoppedDueToBudget: stopRequested,
        },
    };
}
