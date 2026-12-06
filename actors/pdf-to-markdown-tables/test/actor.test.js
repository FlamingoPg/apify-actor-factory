import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { assertSafePublicUrl, isBlockedIp, SsrfError } from '../src/ssrf.js';
import { fetchPdfFromUrl, decodeInlineBase64Pdf, hasPdfMagicHeader } from '../src/fetcher.js';
import { extractPdfBuffer } from '../src/extractor.js';
import { runActor, safeChargeEvent } from '../src/main.js';
import { buildPdfFixture } from './pdf_fixture_builder.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTOR_DIR = resolve(__dirname, '..');

function createStreamResponse(chunks, { status = 200, headers = {} } = {}) {
    let cancelled = false;
    let index = 0;
    const headerMap = new Map(
        Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)])
    );

    const stream = new ReadableStream({
        pull(controller) {
            if (index >= chunks.length) {
                controller.close();
                return;
            }
            const next = chunks[index];
            index += 1;
            controller.enqueue(next instanceof Uint8Array ? next : new TextEncoder().encode(next));
        },
        cancel() {
            cancelled = true;
        },
    }, new CountQueuingStrategy({ highWaterMark: 0 }));

    return {
        response: {
            ok: status >= 200 && status < 300,
            status,
            statusText: status === 200 ? 'OK' : 'Error',
            headers: {
                get: (name) => headerMap.get(String(name).toLowerCase()) ?? null,
            },
            body: stream,
        },
        wasCancelled: () => cancelled,
        chunksRead: () => index,
    };
}

const publicDnsLookup = async () => [{ address: '93.184.216.34', family: 4 }];

test('1. Multi-page PDF: headings (#, ##, ###), metadata, de-hyphenation, and running header/footer removal', async () => {
    const pdfBytes = buildPdfFixture({
        title: 'Enterprise AI Architecture Guide',
        author: 'Jane Doe',
        creationDate: "D:20250514123000Z",
        pages: [
            [
                // Running header & footer
                { x: 50, y: 765, size: 9, text: 'Quarterly Technical Report' },
                { x: 280, y: 28, size: 9, text: 'Page 1 of 3' },
                // Headings & body with hyphenated wrap
                { x: 50, y: 700, size: 22, font: 'F2', text: 'Enterprise AI Architecture' },
                { x: 50, y: 660, size: 15, font: 'F2', text: 'Executive Overview' },
                { x: 50, y: 635, size: 10, text: 'Modern retrieval pipelines deliver transfor-' },
                { x: 50, y: 621, size: 10, text: 'mational accuracy when paired with deterministic' },
                { x: 50, y: 607, size: 10, text: 'coordinate-aware document parsing.' },
                { x: 50, y: 575, size: 12.5, font: 'F2', text: 'Key Capabilities' },
                { x: 50, y: 552, size: 10, text: '- Preserves exact heading hierarchy.' },
                { x: 50, y: 536, size: 10, text: '- Eliminates repeated page noise.' },
            ],
            [
                { x: 50, y: 765, size: 9, text: 'Quarterly Technical Report' },
                { x: 280, y: 28, size: 9, text: 'Page 2 of 3' },
                { x: 50, y: 700, size: 15, font: 'F2', text: 'Pipeline Design' },
                { x: 50, y: 675, size: 10, text: 'Each document is streamed with strict security' },
                { x: 50, y: 661, size: 10, text: 'guardrails before layout reconstruction begins.' },
            ],
            [
                { x: 50, y: 765, size: 9, text: 'Quarterly Technical Report' },
                { x: 280, y: 28, size: 9, text: 'Page 3 of 3' },
                { x: 50, y: 700, size: 15, font: 'F2', text: 'Conclusion' },
                { x: 50, y: 675, size: 10, text: 'Deterministic Markdown yields clean embeddings.' },
            ],
        ],
    });

    const record = await extractPdfBuffer(pdfBytes, {
        sourceUrl: 'https://example.com/guide.pdf',
        filename: 'guide.pdf',
    });

    assert.equal(record.status, 'ok');
    assert.equal(record.pageCount, 3);
    assert.equal(record.processedPages, 3);
    assert.equal(record.title, 'Enterprise AI Architecture Guide');
    assert.equal(record.author, 'Jane Doe');
    assert.equal(record.creationDate, '2025-05-14T12:30:00.000Z');

    // Heading levels (#, ##, ###)
    assert.match(record.markdown, /^# Enterprise AI Architecture$/m);
    assert.match(record.markdown, /^## Executive Overview$/m);
    assert.match(record.markdown, /^### Key Capabilities$/m);
    assert.match(record.markdown, /^## Pipeline Design$/m);
    assert.match(record.markdown, /^## Conclusion$/m);

    // Hyphenated wrap cleaned up
    assert.ok(record.markdown.includes('transformational accuracy'), 'Should rejoin hyphenated line-wrap');
    assert.ok(!record.markdown.includes('transfor-'), 'Should not leave broken hyphen');

    // Running headers & footers stripped
    assert.ok(!record.markdown.includes('Quarterly Technical Report'), 'Should strip repeated running header');
    assert.ok(!record.markdown.includes('Page 1 of 3'), 'Should strip repeated footer page 1');
    assert.ok(!record.markdown.includes('Page 2 of 3'), 'Should strip repeated footer page 2');
    assert.ok(!record.markdown.includes('Page 3 of 3'), 'Should strip repeated footer page 3');

    assert.equal(record.pages.length, 3);
    assert.ok(record.wordCount > 30);
    assert.ok(record.estimatedTokens > 20);

    // Verify maxPages cap & includePageBreakdown: false
    const capped = await extractPdfBuffer(pdfBytes, {
        maxPages: 2,
        includePageBreakdown: false,
    });
    assert.equal(capped.pageCount, 3);
    assert.equal(capped.processedPages, 2);
    assert.equal(capped.pages, undefined);
    assert.ok(!capped.markdown.includes('Conclusion'), 'Page 3 should not be processed when maxPages=2');
});

test('2. Coordinate-aware table detection emits structured JSON tables AND valid GFM Markdown tables', async () => {
    const pdfBytes = buildPdfFixture({
        title: 'Financial Summary Q4',
        pages: [
            [
                { x: 50, y: 720, size: 18, font: 'F2', text: 'Quarterly Financial Metrics' },
                { x: 50, y: 690, size: 10, text: 'The table below summarizes revenue and margin growth across segments.' },

                // Aligned 4-column table
                { x: 50, y: 640, size: 10, font: 'F2', text: 'Segment' },
                { x: 210, y: 640, size: 10, font: 'F2', text: 'Q1 Revenue' },
                { x: 330, y: 640, size: 10, font: 'F2', text: 'Q2 Revenue' },
                { x: 450, y: 640, size: 10, font: 'F2', text: 'YoY Growth' },

                { x: 50, y: 622, size: 10, text: 'Cloud Infra' },
                { x: 210, y: 622, size: 10, text: '$42.5M' },
                { x: 330, y: 622, size: 10, text: '$49.1M' },
                { x: 450, y: 622, size: 10, text: '+15.5%' },

                { x: 50, y: 604, size: 10, text: 'AI Platform' },
                { x: 210, y: 604, size: 10, text: '$18.2M' },
                { x: 330, y: 604, size: 10, text: '$26.8M' },
                { x: 450, y: 604, size: 10, text: '+47.3%' },

                { x: 50, y: 586, size: 10, text: 'Data Pipelines' },
                { x: 210, y: 586, size: 10, text: '$11.0M' },
                { x: 330, y: 586, size: 10, text: '$13.4M' },
                { x: 450, y: 586, size: 10, text: '+21.8%' },

                { x: 50, y: 530, size: 10, text: 'All figures are unaudited and expressed in USD millions.' },
            ],
        ],
    });

    const record = await extractPdfBuffer(pdfBytes, { extractTables: true });

    assert.equal(record.tableCount, 1);
    assert.equal(record.tables.length, 1);

    const tbl = record.tables[0];
    assert.equal(tbl.page, 1);
    assert.deepEqual(tbl.headers, ['Segment', 'Q1 Revenue', 'Q2 Revenue', 'YoY Growth']);
    assert.deepEqual(tbl.rows, [
        ['Cloud Infra', '$42.5M', '$49.1M', '+15.5%'],
        ['AI Platform', '$18.2M', '$26.8M', '+47.3%'],
        ['Data Pipelines', '$11.0M', '$13.4M', '+21.8%'],
    ]);
    assert.deepEqual(tbl.records[1], {
        Segment: 'AI Platform',
        'Q1 Revenue': '$18.2M',
        'Q2 Revenue': '$26.8M',
        'YoY Growth': '+47.3%',
    });

    // Valid GFM table syntax both in table.markdown and inline in document markdown
    assert.ok(tbl.markdown.includes('| Segment | Q1 Revenue | Q2 Revenue | YoY Growth |'));
    assert.ok(tbl.markdown.includes('| --- | --- | --- | --- |'));
    assert.ok(tbl.markdown.includes('| AI Platform | $18.2M | $26.8M | +47.3% |'));
    assert.ok(record.markdown.includes(tbl.markdown));

    // When extractTables=false, no tables should be extracted
    const noTables = await extractPdfBuffer(pdfBytes, { extractTables: false });
    assert.equal(noTables.tableCount, 0);
    assert.deepEqual(noTables.tables, []);
});

test('3. Multi-column reading order reads left column completely before right column', async () => {
    const pdfBytes = buildPdfFixture({
        pages: [
            [
                // Full-width title spanning across the center gutter (x=306)
                { x: 110, y: 730, size: 18, font: 'F2', text: 'Two Column Research Paper Layout Benchmark' },

                // Left column (x = 45..275, width ~220pt > 24% of 612)
                { x: 45, y: 680, size: 10, text: 'LEFT_COL_START alpha beta gamma delta epsilon' },
                { x: 45, y: 665, size: 10, text: 'Left column second sentence with enough words here.' },
                { x: 45, y: 650, size: 10, text: 'Left column third sentence continues reading down.' },
                { x: 45, y: 635, size: 10, text: 'Left column fourth sentence explains the baseline.' },
                { x: 45, y: 620, size: 10, text: 'LEFT_COL_END finishes before right column starts.' },

                // Right column (x = 330..560, width ~220pt > 24% of 612)
                { x: 330, y: 680, size: 10, text: 'RIGHT_COL_START zeta eta theta iota kappa lambda' },
                { x: 330, y: 665, size: 10, text: 'Right column second sentence follows left column.' },
                { x: 330, y: 650, size: 10, text: 'Right column third sentence provides evaluation data.' },
                { x: 330, y: 635, size: 10, text: 'Right column fourth sentence discusses results now.' },
                { x: 330, y: 620, size: 10, text: 'RIGHT_COL_END concludes the two column band.' },
            ],
        ],
    });

    const record = await extractPdfBuffer(pdfBytes, { extractTables: true });

    const leftStartIdx = record.markdown.indexOf('LEFT_COL_START');
    const leftEndIdx = record.markdown.indexOf('LEFT_COL_END');
    const rightStartIdx = record.markdown.indexOf('RIGHT_COL_START');
    const rightEndIdx = record.markdown.indexOf('RIGHT_COL_END');

    assert.ok(leftStartIdx >= 0 && leftEndIdx > leftStartIdx, 'Left column text present in order');
    assert.ok(rightStartIdx > leftEndIdx, 'Right column should appear strictly after left column finishes');
    assert.ok(rightEndIdx > rightStartIdx, 'Right column ends cleanly');
    assert.equal(record.tableCount, 0, 'Two-column prose must not be misclassified as a table');
});

test('4. Overlap-aware RAG chunker produces bounded chunks with accurate pageStart/pageEnd and overlap', async () => {
    const longParaA = 'First page analytical narrative discussing distributed vector indexing and semantic chunk retrieval. '.repeat(4);
    const longParaB = 'Second page architectural deep dive explaining deterministic Markdown generation for agent workflows. '.repeat(4);

    const pdfBytes = buildPdfFixture({
        pages: [
            [
                { x: 50, y: 720, size: 16, font: 'F2', text: 'Section One' },
                { x: 50, y: 690, size: 10, text: longParaA.slice(0, 95) },
                { x: 50, y: 675, size: 10, text: longParaA.slice(95, 190) },
                { x: 50, y: 660, size: 10, text: longParaA.slice(190, 285) },
                { x: 50, y: 645, size: 10, text: longParaA.slice(285) },
            ],
            [
                { x: 50, y: 720, size: 16, font: 'F2', text: 'Section Two' },
                { x: 50, y: 690, size: 10, text: longParaB.slice(0, 95) },
                { x: 50, y: 675, size: 10, text: longParaB.slice(95, 190) },
                { x: 50, y: 660, size: 10, text: longParaB.slice(190, 285) },
                { x: 50, y: 645, size: 10, text: longParaB.slice(285) },
            ],
        ],
    });

    const record = await extractPdfBuffer(pdfBytes, {
        chunkSizeChars: 240,
        chunkOverlapChars: 45,
    });

    assert.ok(record.chunks.length >= 3, `Expected >= 3 chunks, got ${record.chunks.length}`);
    record.chunks.forEach((chunk, idx) => {
        assert.equal(chunk.chunkIndex, idx);
        assert.ok(chunk.pageStart >= 1 && chunk.pageEnd >= chunk.pageStart && chunk.pageEnd <= 2);
        assert.ok(chunk.text.length <= 240, `Chunk ${idx} length ${chunk.text.length} exceeded 240`);
        assert.equal(chunk.estimatedTokens, Math.ceil(chunk.text.length / 4));
    });

    // Verify overlap between consecutive chunks
    let foundOverlap = false;
    for (let i = 1; i < record.chunks.length; i += 1) {
        const prevTailWords = record.chunks[i - 1].text.slice(-30).trim();
        if (prevTailWords.length >= 10 && record.chunks[i].text.includes(prevTailWords.slice(-15))) {
            foundOverlap = true;
            break;
        }
    }
    assert.equal(foundOverlap, true, 'Consecutive RAG chunks should preserve overlap context');
});

test('5. SSRF guard rejects private, loopback, link-local, metadata, IPv6-mapped, non-http schemes, DNS rebinding, and redirect SSRF', async () => {
    const blockedUrls = [
        'file:///etc/passwd',
        'ftp://example.com/file.pdf',
        'gopher://127.0.0.1:6379/_INFO',
        'javascript:alert(1)',
        'http://user:pass@example.com/secret.pdf',
        'http://localhost/test.pdf',
        'http://sub.localhost/test.pdf',
        'http://printer.local/doc.pdf',
        'http://service.internal/doc.pdf',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://127.0.0.1/doc.pdf',
        'http://127.0.0.2:8080/doc.pdf',
        'http://0.0.0.0/doc.pdf',
        'http://10.0.0.1/doc.pdf',
        'http://172.16.5.4/doc.pdf',
        'http://192.168.1.10/doc.pdf',
        'http://100.64.0.1/doc.pdf',
        'http://169.254.169.254/latest/meta-data/',
        'http://2130706433/doc.pdf',       // Decimal 127.0.0.1
        'http://0x7f000001/doc.pdf',       // Hex 127.0.0.1
        'http://[::1]/doc.pdf',
        'http://[::ffff:127.0.0.1]/doc.pdf',
        'http://[::ffff:169.254.169.254]/doc.pdf',
        'http://[fe80::1]/doc.pdf',
        'http://[fc00::1]/doc.pdf',
    ];

    for (const url of blockedUrls) {
        await assert.rejects(
            () => assertSafePublicUrl(url, { lookupImpl: publicDnsLookup }),
            (err) => err instanceof SsrfError,
            `Expected SSRF guard to block: ${url}`
        );
    }

    // DNS resolves public-looking domain to cloud metadata IP -> must block!
    await assert.rejects(
        () => assertSafePublicUrl('https://evil-rebind.example.com/doc.pdf', {
            lookupImpl: async () => [{ address: '169.254.169.254', family: 4 }],
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED'
    );

    // Public IPv4 passes
    assert.equal(isBlockedIp('93.184.216.34'), false);
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
    const safe = await assertSafePublicUrl('https://example.com/paper.pdf', { lookupImpl: publicDnsLookup });
    assert.equal(safe.resolvedAddresses[0], '93.184.216.34');

    // Redirect-based SSRF (public URL redirects to AWS metadata IP) -> must block!
    await assert.rejects(
        () => fetchPdfFromUrl('https://example.com/redirect.pdf', {
            lookupImpl: publicDnsLookup,
            fetchImpl: async () => ({
                ok: false,
                status: 302,
                statusText: 'Found',
                headers: { get: (h) => (h.toLowerCase() === 'location' ? 'http://169.254.169.254/latest/meta-data/' : null) },
                body: null,
            }),
        }),
        (err) => err.code === 'SSRF_BLOCKED'
    );
});

test('6. Invalid PDF magic header & oversized files are aborted before buffering full body', async () => {
    assert.equal(hasPdfMagicHeader(new TextEncoder().encode('%PDF-1.7\n...')), true);
    assert.equal(hasPdfMagicHeader(new TextEncoder().encode('<!DOCTYPE html><html></html>')), false);

    // 6a. Invalid HTML stream should cancel immediately on first chunk
    const htmlStream = createStreamResponse([
        '<!DOCTYPE html><html><body>Not a PDF</body></html>',
        'A'.repeat(10000),
        'B'.repeat(10000),
    ]);

    await assert.rejects(
        () => fetchPdfFromUrl('https://example.com/not-a-pdf.html', {
            lookupImpl: publicDnsLookup,
            fetchImpl: async () => htmlStream.response,
        }),
        (err) => err.code === 'INVALID_PDF_MAGIC'
    );
    assert.equal(htmlStream.wasCancelled(), true, 'Reader must cancel immediately on invalid magic header');
    assert.equal(htmlStream.chunksRead(), 1, 'Should not read remaining chunks after invalid header');

    // 6b. Oversized Content-Length rejected before reading body
    const hugeHeaderStream = createStreamResponse(['%PDF-1.4\n'], {
        headers: { 'content-length': String(30 * 1024 * 1024) },
    });
    await assert.rejects(
        () => fetchPdfFromUrl('https://example.com/huge.pdf', {
            maxFileSizeMb: 5,
            lookupImpl: publicDnsLookup,
            fetchImpl: async () => hugeHeaderStream.response,
        }),
        (err) => err.code === 'FILE_TOO_LARGE'
    );
    assert.equal(hugeHeaderStream.chunksRead(), 0, 'Should abort before reading any body chunks');

    // 6c. Oversized streamed body without Content-Length aborted mid-stream
    const chunkA = new Uint8Array(600 * 1024);
    chunkA.set(new TextEncoder().encode('%PDF-1.4\n'), 0);
    const chunkB = new Uint8Array(600 * 1024);
    const chunkC = new Uint8Array(600 * 1024);
    const oversizedStream = createStreamResponse([chunkA, chunkB, chunkC]);

    await assert.rejects(
        () => fetchPdfFromUrl('https://example.com/stream-huge.pdf', {
            maxFileSizeMb: 1, // 1 MB cap
            lookupImpl: publicDnsLookup,
            fetchImpl: async () => oversizedStream.response,
        }),
        (err) => err.code === 'FILE_TOO_LARGE'
    );
    assert.equal(oversizedStream.wasCancelled(), true);
    assert.equal(oversizedStream.chunksRead(), 2, 'Should abort on chunk 2 (1.2MB > 1MB) before chunk 3');

    // 6d. Invalid inline base64 PDF rejected
    assert.throws(
        () => decodeInlineBase64Pdf({
            filename: 'bad.pdf',
            base64: Buffer.from('NOT A PDF FILE').toString('base64'),
        }),
        (err) => err.code === 'INVALID_PDF_MAGIC'
    );
});

test('7. Full Apify Actor lifecycle, inlineBase64Pdfs, PPE charge counting & local fallback', async () => {
    const validPdfA = buildPdfFixture({
        title: 'Remote Report',
        pages: [[{ x: 50, y: 700, size: 16, font: 'F2', text: 'Remote PDF Heading' }, { x: 50, y: 670, size: 10, text: 'Remote body content.' }]],
    });
    const validPdfB = buildPdfFixture({
        title: 'Inline n8n Invoice',
        pages: [[{ x: 50, y: 700, size: 16, font: 'F2', text: 'Invoice 2025' }, { x: 50, y: 670, size: 10, text: 'Private workflow PDF.' }]],
    });

    const pushedItems = [];
    const chargeCalls = [];
    const kvStore = new Map();
    let initialized = false;
    let exitedMessage = null;

    const mockActor = {
        init: async () => { initialized = true; },
        getInput: async () => ({
            pdfUrls: [
                'https://example.com/remote-report.pdf',
                'http://127.0.0.1/blocked.pdf',
                'https://example.com/fake.pdf',
            ],
            inlineBase64Pdfs: [
                {
                    filename: 'invoice.pdf',
                    base64: `data:application/pdf;base64,${Buffer.from(validPdfB).toString('base64')}`,
                },
            ],
            concurrency: 2,
        }),
        pushData: async (item) => { pushedItems.push(item); },
        charge: async (opts) => {
            chargeCalls.push(opts);
            return { chargedCount: opts.count, eventChargeLimitReached: false };
        },
        setValue: async (k, v) => { kvStore.set(k, v); },
        exit: async (msg) => { exitedMessage = msg; },
    };

    const mockFetch = async (url) => {
        if (url === 'https://example.com/remote-report.pdf') {
            return createStreamResponse([validPdfA], {
                headers: { 'content-disposition': 'attachment; filename="Q1-Report.pdf"' },
            }).response;
        }
        return createStreamResponse(['<html><body>Not PDF</body></html>']).response;
    };

    const runResult = await runActor({
        actorSdk: mockActor,
        fetchImpl: mockFetch,
        lookupImpl: publicDnsLookup,
    });

    assert.equal(initialized, true);
    assert.ok(exitedMessage && exitedMessage.includes('2 succeeded, 2 failed'));
    assert.equal(pushedItems.length, 4);
    assert.equal(runResult.summary.succeededCount, 2);
    assert.equal(runResult.summary.failedCount, 2);

    // PPE charging: ONLY 2 successful PDFs charged at $0.0025 each = $0.005
    assert.equal(chargeCalls.length, 2);
    assert.deepEqual(chargeCalls[0], { eventName: 'pdf-extracted', count: 1 });
    assert.deepEqual(chargeCalls[1], { eventName: 'pdf-extracted', count: 1 });
    assert.equal(runResult.billing.totalChargedCount, 2);
    assert.equal(runResult.billing.totalChargedUsd, 0.005);

    // Check filenames & inline URL format
    const okItems = pushedItems.filter((r) => r.status === 'ok');
    assert.ok(okItems.some((r) => r.filename === 'Q1-Report.pdf'));
    assert.ok(okItems.some((r) => r.sourceUrl === 'inline://invoice.pdf' && r.title === 'Inline n8n Invoice'));

    const errItems = pushedItems.filter((r) => r.status === 'error');
    assert.ok(errItems.some((r) => r.errorCode === 'SSRF_BLOCKED'));
    assert.ok(errItems.some((r) => r.errorCode === 'INVALID_PDF_MAGIC'));

    // Verify safeChargeEvent local fallback when Actor.charge throws
    const fallbackLedger = { events: [], totalChargedCount: 0, totalChargedUsd: 0 };
    const fallbackCharge = await safeChargeEvent(
        { charge: async () => { throw new Error('PPE not enabled locally'); } },
        { eventName: 'pdf-extracted', count: 1 },
        fallbackLedger
    );
    assert.equal(fallbackCharge.mode, 'local-fallback');
    assert.equal(fallbackCharge.chargedUsd, 0.0025);
    assert.equal(fallbackLedger.totalChargedCount, 1);
});

test('8. Apify Store packaging manifests & Dockerfile conform to spec', () => {
    const actorJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/actor.json'), 'utf8'));
    const inputSchema = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/input_schema.json'), 'utf8'));
    const ppe = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/pay_per_event.json'), 'utf8'));
    const mcp = JSON.parse(readFileSync(join(ACTOR_DIR, 'mcp_tool_schema.json'), 'utf8'));
    const dockerfile = readFileSync(join(ACTOR_DIR, 'Dockerfile'), 'utf8');

    assert.equal(actorJson.actorSpecification, 1);
    assert.equal(actorJson.name, 'pdf-to-markdown-tables');
    assert.ok(actorJson.storages?.dataset?.views?.overview);

    assert.equal(inputSchema.schemaVersion, 1);
    assert.ok(inputSchema.properties.pdfUrls.prefill.length >= 1);
    assert.ok(inputSchema.properties.inlineBase64Pdfs);
    assert.equal(inputSchema.properties.maxFileSizeMb.default, 25);
    assert.equal(inputSchema.properties.maxPages.default, 100);
    assert.equal(inputSchema.properties.extractTables.default, true);
    assert.equal(inputSchema.properties.chunkSizeChars.default, 1500);
    assert.equal(inputSchema.properties.chunkOverlapChars.default, 150);
    assert.equal(inputSchema.properties.includePageBreakdown.default, true);
    assert.equal(inputSchema.properties.concurrency.default, 4);

    assert.equal(ppe.pricingModel, 'PAY_PER_EVENT');
    assert.equal(ppe.events['pdf-extracted'].eventPriceUsd, 0.0025);

    assert.equal(mcp.apifyActor.actorName, 'pdf-to-markdown-tables');
    assert.match(dockerfile, /FROM\s+apify\/actor-node:22/);
    assert.match(dockerfile, /CMD\s+\["node",\s*"src\/main\.js"\]/);
});
