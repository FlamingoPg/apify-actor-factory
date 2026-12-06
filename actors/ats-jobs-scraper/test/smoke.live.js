/**
 * Live-network smoke test against real public ATS boards across all 5 platforms.
 * Run with: NODE_USE_ENV_PROXY=1 node test/smoke.live.js
 */

import assert from 'node:assert/strict';
import { runAtsJobsScraper } from '../src/scraper.js';

const LIVE_TARGETS = [
    { platform: 'greenhouse', companySlug: 'stripe' },
    { platform: 'auto', url: 'https://jobs.lever.co/spotify' },
    { platform: 'ashby', companySlug: 'linear' },
    { platform: 'smartrecruiters', companySlug: 'BoschGroup' },
    { platform: 'auto', url: 'https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite' },
];

const REQUIRED_FIELDS = [
    'jobId',
    'atsPlatform',
    'company',
    'title',
    'department',
    'location',
    'remoteType',
    'employmentType',
    'salaryMin',
    'salaryMax',
    'salaryCurrency',
    'salaryRaw',
    'techStackTags',
    'postedAt',
    'updatedAt',
    'applyUrl',
    'descriptionText',
    'descriptionMarkdown',
    'scrapedAt',
];

async function main() {
    console.log('Running live ATS smoke test against 5 real public boards...\n');

    const result = await runAtsJobsScraper({
        targets: LIVE_TARGETS,
        maxJobsPerCompany: 5,
        includeDescription: true,
        concurrency: 5,
    });

    const { summary, jobs } = result;

    console.log('=== Per-Platform Results ===');
    for (const stat of summary.targetStats) {
        const sampleJob = jobs.find((j) => j.atsPlatform === stat.platform && j.jobId.includes(stat.companySlug));
        console.log(
            `[${stat.platform.padEnd(15)}] ${stat.companySlug.padEnd(14)} fetched=${String(stat.fetchedCount).padStart(4)} emitted=${stat.emittedCount} latency=${stat.latencyMs}ms error=${stat.error || 'none'}`
        );
        if (sampleJob) {
            console.log(
                `   sample: "${sampleJob.title}" | loc="${sampleJob.location}" | remote=${sampleJob.remoteType} | salary=${sampleJob.salaryRaw || 'n/a'} | tags=[${sampleJob.techStackTags.slice(0, 6).join(', ')}]`
            );
        }
    }

    console.log(`\nTotal normalized jobs: ${summary.totalJobsEmitted} | Errors: ${summary.targetsFailed} | Total latency: ${summary.totalLatencyMs}ms`);

    assert.equal(summary.targetsFailed, 0, `Expected 0 errors, got: ${JSON.stringify(summary.errors)}`);
    assert.equal(summary.targetsSucceeded, LIVE_TARGETS.length);
    assert.ok(jobs.length >= 15, `Expected at least 15 live normalized jobs, got ${jobs.length}`);

    for (const job of jobs) {
        for (const field of REQUIRED_FIELDS) {
            assert.ok(Object.prototype.hasOwnProperty.call(job, field), `Missing field ${field} on ${job.jobId}`);
        }
        assert.ok(typeof job.title === 'string' && job.title.length > 0, `Empty title on ${job.jobId}`);
        assert.ok(['remote', 'hybrid', 'onsite', 'unknown'].includes(job.remoteType), `Invalid remoteType on ${job.jobId}`);
        assert.ok(Array.isArray(job.techStackTags), `techStackTags not array on ${job.jobId}`);
        assert.ok(typeof job.applyUrl === 'string' && job.applyUrl.startsWith('https://'), `Invalid applyUrl on ${job.jobId}: ${job.applyUrl}`);
    }

    console.log('\nPASS: All 5 live ATS platforms returned valid normalized B2B job records with 0 errors.');
}

main().catch((err) => {
    console.error('\nFAIL:', err);
    process.exit(1);
});
