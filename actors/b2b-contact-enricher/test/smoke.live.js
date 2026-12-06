import assert from 'node:assert/strict';
import { runBatchEnrichment } from '../src/enricher.js';

const TARGETS = [
    'https://apify.com',
    'https://stripe.com',
    'https://linear.app',
];

async function main() {
    console.log(`[smoke.live] Enriching ${TARGETS.length} live B2B websites: ${TARGETS.join(', ')}...`);
    const startedAt = Date.now();

    const { results, summary } = await runBatchEnrichment({
        domains: TARGETS,
        maxPagesPerSite: 4,
        verifyEmailsDns: true,
        detectTechStack: true,
        concurrency: 3,
        requestTimeoutMs: 20000,
    });

    const elapsedMs = Date.now() - startedAt;

    console.log('\n=== LIVE SMOKE RESULTS ===');
    for (const r of results) {
        const activeSocials = Object.entries(r.socialLinks || {})
            .filter(([, v]) => Boolean(v))
            .map(([k, v]) => `${k}=${v}`);

        console.log(JSON.stringify({
            domain: r.domain,
            status: r.status,
            error: r.error,
            companyName: r.company?.name,
            pagesCrawled: r.pagesCrawled,
            primaryEmail: r.primaryEmail,
            emailsCount: r.emails.length,
            domainDns: {
                deliverabilityStatus: r.domainDns?.deliverabilityStatus,
                mailProvider: r.domainDns?.mailProvider,
                mxValid: r.domainDns?.mxValid,
                hasSpf: r.domainDns?.hasSpf,
                hasDmarc: r.domainDns?.hasDmarc,
            },
            phonesCount: r.phones.length,
            socials: activeSocials,
            techStack: r.techStack,
        }, null, 2));
    }

    console.log(`\nSummary (${elapsedMs}ms):`, JSON.stringify(summary));

    // Strict assertions
    assert.equal(results.length, 3, 'Expected 3 results');
    assert.equal(summary.errorCount, 0, 'Expected 0 crawl errors');
    assert.equal(summary.ssrfBlockedCount, 0, 'Expected 0 SSRF blocks on public sites');
    assert.equal(summary.enrichedCount, 3, 'Expected all 3 sites enriched');

    for (const r of results) {
        assert.equal(r.status, 'enriched', `Expected ${r.domain} status to be enriched`);
        assert.ok(r.pagesCrawled >= 1, `Expected ${r.domain} to crawl >= 1 page`);
        assert.equal(r.domainDns?.deliverabilityStatus, 'valid_mx', `Expected ${r.domain} live MX valid`);
        assert.ok(r.domainDns?.mailProvider, `Expected ${r.domain} mailProvider detected`);
        assert.ok(r.socialProfiles.length >= 1, `Expected ${r.domain} to have >= 1 social link`);
        assert.ok(r.techStack.length >= 1, `Expected ${r.domain} to have >= 1 tech stack signal`);
    }

    console.log('\n[smoke.live] PASS — all 3 live B2B websites enriched with 0 errors.');
}

main().catch((err) => {
    console.error('[smoke.live] FAIL:', err);
    process.exitCode = 1;
});
