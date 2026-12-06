import assert from 'node:assert/strict';
import { runPdfExtractionBatch } from '../src/extractor.js';

const LIVE_TEST_URLS = [
    'https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf',
    'https://arxiv.org/pdf/1706.03762.pdf',
];

async function main() {
    console.log('Running live-network PDF extraction smoke test against:');
    for (const u of LIVE_TEST_URLS) console.log(`  - ${u}`);

    const startedAt = Date.now();
    const { results, summary } = await runPdfExtractionBatch({
        pdfUrls: LIVE_TEST_URLS,
        maxFileSizeMb: 25,
        maxPages: 25,
        extractTables: true,
        chunkSizeChars: 1500,
        chunkOverlapChars: 150,
        includePageBreakdown: true,
        concurrency: 2,
    });
    const elapsedMs = Date.now() - startedAt;

    console.log('\nBatch summary:', JSON.stringify({ ...summary, elapsedMs }, null, 2));

    assert.equal(summary.failedCount, 0, `Expected 0 errors, got ${summary.failedCount}: ${JSON.stringify(results.filter((r) => r.status !== 'ok'))}`);
    assert.equal(summary.succeededCount, LIVE_TEST_URLS.length);

    for (const item of results) {
        console.log(`\n--- ${item.filename} (${item.sourceUrl}) ---`);
        console.log(`  title:           ${item.title}`);
        console.log(`  author:          ${item.author}`);
        console.log(`  creationDate:    ${item.creationDate}`);
        console.log(`  pages:           ${item.processedPages}/${item.pageCount}`);
        console.log(`  tables:          ${item.tableCount}`);
        console.log(`  chunks:          ${item.chunks.length}`);
        console.log(`  words / tokens:  ${item.wordCount} / ${item.estimatedTokens}`);
        console.log(`  markdown sample: ${item.markdown.slice(0, 260).replace(/\n/g, ' \\n ')}`);

        assert.equal(item.status, 'ok');
        assert.ok(item.processedPages >= 1, `${item.filename} should have >= 1 processed page`);
        assert.ok(item.markdown.length > 10, `${item.filename} should produce non-empty markdown`);
        assert.ok(item.chunks.length >= 1, `${item.filename} should produce >= 1 RAG chunk`);
        assert.ok(Array.isArray(item.pages) && item.pages.length === item.processedPages);
    }

    // Specific assertions on Attention Is All You Need (arXiv 1706.03762)
    const arxiv = results.find((r) => r.sourceUrl.includes('1706.03762'));
    assert.ok(arxiv, 'arXiv result should be present');
    assert.ok(arxiv.pageCount >= 10, `Expected arXiv paper to have >= 10 pages, got ${arxiv.pageCount}`);
    assert.ok(/^#{1,3}\s+/m.test(arxiv.markdown), 'arXiv markdown should contain detected headings (# / ## / ###)');
    assert.ok(arxiv.tableCount >= 1, `Expected arXiv paper to extract >= 1 table, got ${arxiv.tableCount}`);
    assert.ok(arxiv.chunks.length >= 10, `Expected >= 10 RAG chunks for arXiv paper, got ${arxiv.chunks.length}`);

    const sampleTable = arxiv.tables[0];
    console.log('\nSample extracted table (page ' + sampleTable.page + '):');
    console.log(sampleTable.markdown.split('\n').slice(0, 8).join('\n'));
    assert.ok(sampleTable.headers.length >= 2);
    assert.ok(sampleTable.rows.length >= 1);
    assert.ok(sampleTable.markdown.includes('| --- |'));

    console.log('\nLIVE SMOKE TEST PASSED (0 errors).');
}

main().catch((err) => {
    console.error('\nLIVE SMOKE TEST FAILED:', err);
    process.exitCode = 1;
});
