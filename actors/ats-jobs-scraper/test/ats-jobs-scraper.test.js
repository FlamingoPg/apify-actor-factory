import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    fetchAshbyJobs,
    fetchGreenhouseJobs,
    fetchLeverJobs,
    fetchSmartRecruitersJobs,
    fetchWorkdayJobs,
    normalizeAshbyJob,
    normalizeGreenhouseJob,
    normalizeLeverJob,
    normalizeSmartRecruitersJob,
    normalizeWorkdayJob,
    safeFetchJson,
} from '../src/connectors.js';
import {
    decodeHtmlEntities,
    detectRemoteType,
    extractSalary,
    extractTechStackTags,
    htmlToMarkdown,
    htmlToText,
    normalizeIsoDate,
} from '../src/extractors.js';
import { matchesJobFilters } from '../src/filters.js';
import { executeActor, PPE_EVENT_NAME, PPE_UNIT_PRICE_USD } from '../src/main.js';
import { runAtsJobsScraper } from '../src/scraper.js';
import { SsrfError, assertSafeAtsUrl, validateCompanySlug } from '../src/security.js';
import { parseAtsUrl, resolveTarget } from '../src/targets.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTOR_DIR = join(__dirname, '..');
const FIXED_NOW = new Date('2026-12-06T12:00:00.000Z');
const noopSleep = async () => {};

function jsonResponse(payload, status = 200, headers = {}) {
    const headerMap = new Map(
        Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
    );
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: {
            get: (name) => headerMap.get(String(name).toLowerCase()) ?? null,
        },
        text: async () => (typeof payload === 'string' ? payload : JSON.stringify(payload)),
    };
}

// ============================================================================
// 1. Metadata & Apify Packaging Validation
// ============================================================================

test('Apify .actor metadata, input schema, and PPE config are valid', () => {
    const actorJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/actor.json'), 'utf8'));
    const inputSchema = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/input_schema.json'), 'utf8'));
    const ppeJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor/pay_per_event.json'), 'utf8'));

    assert.equal(actorJson.actorSpecification, 1);
    assert.equal(actorJson.name, 'ats-jobs-scraper');
    assert.equal(actorJson.input, './input_schema.json');
    assert.equal(actorJson.dockerfile, '../Dockerfile');
    assert.ok(actorJson.storages?.dataset?.views?.overview?.display?.component === 'table');

    assert.equal(inputSchema.schemaVersion, 1);
    assert.ok(Array.isArray(inputSchema.properties.targets.prefill));
    assert.ok(inputSchema.properties.targets.prefill.length >= 3);
    assert.equal(inputSchema.properties.maxJobsPerCompany.default, 100);
    assert.equal(inputSchema.properties.includeDescription.default, true);

    assert.equal(ppeJson.pricingModel, 'PAY_PER_EVENT');
    assert.equal(ppeJson.events['job-scraped'].eventPriceUsd, 0.003);
});

// ============================================================================
// 2. URL Auto-Detection & Target Resolution
// ============================================================================

test('Auto-detects all 5 ATS platforms from career URLs and explicit objects', () => {
    const gh1 = parseAtsUrl('https://boards.greenhouse.io/stripe');
    assert.equal(gh1.platform, 'greenhouse');
    assert.equal(gh1.companySlug, 'stripe');

    const gh2 = parseAtsUrl('https://job-boards.greenhouse.io/anthropic/jobs/12345');
    assert.equal(gh2.platform, 'greenhouse');
    assert.equal(gh2.companySlug, 'anthropic');

    const lvUs = parseAtsUrl('https://jobs.lever.co/spotify');
    assert.equal(lvUs.platform, 'lever');
    assert.equal(lvUs.companySlug, 'spotify');
    assert.equal(lvUs.region, 'us');

    const lvEu = parseAtsUrl('https://jobs.eu.lever.co/acme-eu');
    assert.equal(lvEu.platform, 'lever');
    assert.equal(lvEu.companySlug, 'acme-eu');
    assert.equal(lvEu.region, 'eu');

    const ashby = parseAtsUrl('https://jobs.ashbyhq.com/openai');
    assert.equal(ashby.platform, 'ashby');
    assert.equal(ashby.companySlug, 'openai');

    const sr = parseAtsUrl('https://jobs.smartrecruiters.com/BoschGroup');
    assert.equal(sr.platform, 'smartrecruiters');
    assert.equal(sr.companySlug, 'BoschGroup');

    const wd1 = parseAtsUrl('https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite');
    assert.equal(wd1.platform, 'workday');
    assert.equal(wd1.workdayTenant, 'nvidia');
    assert.equal(wd1.workdaySite, 'NVIDIAExternalCareerSite');
    assert.equal(wd1.workdayHost, 'nvidia.wd5.myworkdayjobs.com');

    const wd2 = parseAtsUrl('https://salesforce.wd12.myworkdayjobs.com/en-US/External_Career_Site');
    assert.equal(wd2.platform, 'workday');
    assert.equal(wd2.workdayTenant, 'salesforce');
    assert.equal(wd2.workdaySite, 'External_Career_Site');
    assert.equal(wd2.workdayLocale, 'en-US');

    // Explicit target objects & raw string target
    const explicit = resolveTarget({ platform: 'greenhouse', companySlug: 'cloudflare', companyName: 'Cloudflare' });
    assert.equal(explicit.platform, 'greenhouse');
    assert.equal(explicit.companySlug, 'cloudflare');
    assert.equal(explicit.companyName, 'Cloudflare');

    const rawStr = resolveTarget('https://jobs.ashbyhq.com/linear');
    assert.equal(rawStr.platform, 'ashby');
    assert.equal(rawStr.companySlug, 'linear');
});

// ============================================================================
// 3. SSRF Hardening & Untrusted Redirect Rejection
// ============================================================================

test('SSRF guard blocks internal IPs, non-HTTPS, credentials, custom ports, lookalikes, and traversal', () => {
    const maliciousUrls = [
        'http://boards.greenhouse.io/stripe',
        'file:///etc/passwd',
        'https://127.0.0.1/v1/boards/stripe/jobs',
        'https://169.254.169.254/latest/meta-data/',
        'https://localhost/stripe',
        'https://[::1]/stripe',
        'https://user:pass@boards.greenhouse.io/stripe',
        'https://boards.greenhouse.io:8080/stripe',
        'https://boards.greenhouse.io.evil.com/stripe',
        'https://evil.myworkdayjobs.com/site',
        'https://nvidia.wd5.myworkdayjobs.com.attacker.io/site',
        'https://boards.greenhouse.io/../../etc/passwd',
        'https://boards.greenhouse.io/%2e%2e/secret',
    ];

    for (const url of maliciousUrls) {
        assert.throws(
            () => assertSafeAtsUrl(url),
            (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED',
            `Expected SsrfError for malicious URL: ${url}`
        );
    }

    assert.throws(() => validateCompanySlug('../admin'), SsrfError);
    assert.throws(() => validateCompanySlug('stripe/jobs?x=1'), SsrfError);
    assert.throws(() => validateCompanySlug('stripe%2fadmin'), SsrfError);
});

test('safeFetchJson blocks redirects to untrusted domains (SSRF redirect bypass)', async () => {
    const mockFetch = async () => jsonResponse('', 302, {
        location: 'https://169.254.169.254/latest/meta-data/',
    });

    await assert.rejects(
        () => safeFetchJson('https://boards-api.greenhouse.io/v1/boards/stripe/jobs', {
            platform: 'greenhouse',
            fetchImpl: mockFetch,
            sleepImpl: noopSleep,
        }),
        (err) => err instanceof SsrfError && err.code === 'SSRF_BLOCKED'
    );
});

test('runAtsJobsScraper fails fast on SSRF target before making network requests', async () => {
    let fetchCalls = 0;
    await assert.rejects(
        () => runAtsJobsScraper(
            { targets: [{ platform: 'auto', url: 'http://169.254.169.254/latest/meta-data/' }] },
            {
                fetchImpl: async () => {
                    fetchCalls += 1;
                    return jsonResponse({});
                },
            }
        ),
        SsrfError
    );
    assert.equal(fetchCalls, 0);
});

// ============================================================================
// 4. Extractors: HTML, Salary, Remote Type, Tech Stack, Dates
// ============================================================================

test('HTML entity decoding, Markdown conversion, and text extraction work on double-encoded HTML', () => {
    const encoded = '&lt;h3&gt;About Role&lt;/h3&gt;&lt;p&gt;Build &lt;strong&gt;Rust&lt;/strong&gt; &amp;amp; TypeScript services.&lt;/p&gt;&lt;ul&gt;&lt;li&gt;Deploy on Kubernetes&lt;/li&gt;&lt;/ul&gt;&lt;script&gt;alert(1)&lt;/script&gt;';
    assert.ok(decodeHtmlEntities(encoded).includes('<h3>About Role</h3>'));

    const md = htmlToMarkdown(encoded);
    assert.ok(md.includes('### About Role'));
    assert.ok(md.includes('**Rust**'));
    assert.ok(md.includes('- Deploy on Kubernetes'));
    assert.ok(!md.includes('alert(1)'));

    const txt = htmlToText(encoded);
    assert.ok(txt.includes('About Role'));
    assert.ok(txt.includes('Rust & TypeScript services.'));
    assert.ok(!txt.includes('<h3>'));
    assert.ok(!txt.includes('alert(1)'));
});

test('Salary extraction handles structured data, text ranges, currencies, and avoids false positives', () => {
    const s1 = extractSalary({
        descriptionText: 'The base salary range for this role is $185,000 - $245,000 USD plus equity.',
    });
    assert.deepEqual(s1, {
        salaryMin: 185000,
        salaryMax: 245000,
        salaryCurrency: 'USD',
        salaryRaw: '$185,000 - $245,000 USD',
    });

    const s2 = extractSalary({
        descriptionText: 'Compensation: £85k–£110k depending on experience.',
    });
    assert.equal(s2.salaryMin, 85000);
    assert.equal(s2.salaryMax, 110000);
    assert.equal(s2.salaryCurrency, 'GBP');

    const s3 = extractSalary({
        descriptionText: 'Range: EUR 90,000 to 120,000 per year.',
    });
    assert.equal(s3.salaryMin, 90000);
    assert.equal(s3.salaryMax, 120000);
    assert.equal(s3.salaryCurrency, 'EUR');

    // Structured Ashby/Lever takes precedence
    const s4 = extractSalary({
        structured: { min: 220000, max: 300000, currency: 'USD', raw: '$220K – $300K • Offers Equity' },
        descriptionText: 'Irrelevant $100,000 - $120,000 text',
    });
    assert.equal(s4.salaryMin, 220000);
    assert.equal(s4.salaryMax, 300000);
    assert.equal(s4.salaryCurrency, 'USD');
    assert.equal(s4.salaryRaw, '$220K – $300K • Offers Equity');

    // Must ignore funding amounts ($100M - $200M) and 401(k)
    const sFalse = extractSalary({
        descriptionText: 'Backed by $100M - $200M in Series C funding. Includes 401(k) matching and $500 WFH stipend.',
    });
    assert.equal(sFalse.salaryMin, null);
    assert.equal(sFalse.salaryMax, null);
});

test('Remote classification distinguishes remote, hybrid, onsite, and unknown accurately', () => {
    assert.equal(detectRemoteType({ isRemote: true, location: 'San Francisco' }), 'remote');
    assert.equal(detectRemoteType({ isHybrid: true, location: 'London' }), 'hybrid');
    assert.equal(detectRemoteType({ workplaceType: 'OnSite', location: 'NYC' }), 'onsite');
    assert.equal(detectRemoteType({ location: 'Remote - US' }), 'remote');
    assert.equal(detectRemoteType({ location: 'San Francisco (Hybrid)' }), 'hybrid');
    assert.equal(detectRemoteType({ location: 'Berlin', descriptionText: 'This is a 100% remote position.' }), 'remote');
    assert.equal(detectRemoteType({ location: 'Austin, TX', descriptionText: '3 days per week in the office.' }), 'hybrid');
    assert.equal(detectRemoteType({ location: 'Tokyo', descriptionText: 'Great team culture.' }), 'unknown');
});

test('Tech stack extraction finds target technologies without common false positives', () => {
    const tags = extractTechStackTags(
        'Staff AI Platform Engineer (Python / Rust)',
        'Build LLM inference with PyTorch, CUDA, Kubernetes, TypeScript, React, PostgreSQL, Kafka, and C++. Go to market with JavaScript SDKs.'
    );
    for (const expected of ['Python', 'Rust', 'LLM', 'PyTorch', 'CUDA', 'Kubernetes', 'TypeScript', 'React', 'PostgreSQL', 'Kafka', 'C++', 'JavaScript']) {
        assert.ok(tags.includes(expected), `Missing expected tag: ${expected}`);
    }
    // Must NOT false-positive "Go" from "Go to market" or "Java" from "JavaScript"
    assert.ok(!tags.includes('Go'), 'Should not false-positive Go from "Go to market"');
    assert.ok(!tags.includes('Java'), 'Should not false-positive Java from "JavaScript"');
});

test('ISO date normalizer parses epoch ms, ISO strings, and Workday relative dates', () => {
    assert.equal(normalizeIsoDate('Posted Today', FIXED_NOW), '2026-12-06T00:00:00.000Z');
    assert.equal(normalizeIsoDate('Posted Yesterday', FIXED_NOW), '2026-12-05T00:00:00.000Z');
    assert.equal(normalizeIsoDate('Posted 3 Days Ago', FIXED_NOW), '2026-12-03T00:00:00.000Z');
    assert.equal(normalizeIsoDate(1700000000000, FIXED_NOW), new Date(1700000000000).toISOString());
});

// ============================================================================
// 5. All 5 ATS Normalizers & Connectors (Deterministic Offline Mocks)
// ============================================================================

test('Normalizes Greenhouse, Lever, Ashby, SmartRecruiters, and Workday into identical B2B schema', async () => {
    const requiredKeys = [
        'jobId', 'atsPlatform', 'company', 'title', 'department', 'location',
        'remoteType', 'employmentType', 'salaryMin', 'salaryMax', 'salaryCurrency',
        'salaryRaw', 'techStackTags', 'postedAt', 'updatedAt', 'applyUrl',
        'descriptionText', 'descriptionMarkdown', 'scrapedAt',
    ];

    // 1. Greenhouse
    const ghJob = normalizeGreenhouseJob({
        id: 8138044,
        title: 'Senior Distributed Systems Engineer',
        company_name: 'Stripe',
        location: { name: 'San Francisco, CA (Hybrid)' },
        departments: [{ name: 'Core Infrastructure' }],
        first_published: '2026-11-01T10:00:00Z',
        updated_at: '2026-11-15T12:00:00Z',
        absolute_url: 'https://stripe.com/jobs/listing/8138044',
        content: '&lt;p&gt;Work with Rust, Go programming, and Kubernetes. Salary: $210,000 - $280,000.&lt;/p&gt;',
        metadata: [{ name: 'Employment Type', value: 'Full-Time' }],
    }, { companySlug: 'stripe', now: FIXED_NOW });

    assert.equal(ghJob.atsPlatform, 'greenhouse');
    assert.equal(ghJob.company, 'Stripe');
    assert.equal(ghJob.remoteType, 'hybrid');
    assert.equal(ghJob.employmentType, 'Full-time');
    assert.equal(ghJob.salaryMin, 210000);
    assert.equal(ghJob.salaryMax, 280000);
    assert.ok(ghJob.techStackTags.includes('Rust'));
    assert.ok(ghJob.techStackTags.includes('Go'));
    assert.ok(ghJob.techStackTags.includes('Kubernetes'));

    // 2. Lever
    const lvJob = normalizeLeverJob({
        id: 'lev-101',
        text: 'Staff Machine Learning Engineer',
        categories: { department: 'AI', team: 'Foundations', location: 'Remote - US', commitment: 'Full-time' },
        workplaceType: 'remote',
        createdAt: 1793491200000,
        description: '<p>Build LLM training pipelines with PyTorch and AWS.</p>',
        lists: [{ text: 'Requirements', content: '<li>Python and CUDA experience</li>' }],
        salaryRange: { min: 230000, max: 310000, currency: 'USD' },
        applyUrl: 'https://jobs.lever.co/acme/lev-101/apply',
    }, { companySlug: 'acme', companyName: 'Acme AI', now: FIXED_NOW });

    assert.equal(lvJob.atsPlatform, 'lever');
    assert.equal(lvJob.remoteType, 'remote');
    assert.equal(lvJob.department, 'AI / Foundations');
    assert.equal(lvJob.salaryMin, 230000);
    assert.equal(lvJob.salaryMax, 310000);
    assert.ok(lvJob.techStackTags.includes('PyTorch'));
    assert.ok(lvJob.techStackTags.includes('CUDA'));

    // 3. Ashby
    const ashJob = normalizeAshbyJob({
        id: 'ash-202',
        title: 'Senior Fullstack Engineer',
        department: 'Product',
        team: 'Core',
        employmentType: 'FullTime',
        location: 'Europe',
        isRemote: true,
        workplaceType: 'Remote',
        publishedAt: '2026-10-20T09:00:00Z',
        applyUrl: 'https://jobs.ashbyhq.com/linear/ash-202/application',
        descriptionHtml: '<p>TypeScript, React, GraphQL, and PostgreSQL.</p>',
        descriptionPlain: 'TypeScript, React, GraphQL, and PostgreSQL.',
        compensation: {
            compensationTierSummary: '$190K – $240K • Offers Equity',
            summaryComponents: [{ compensationType: 'Salary', minValue: 190000, maxValue: 240000, currencyCode: 'USD' }],
        },
    }, { companySlug: 'linear', companyName: 'Linear', now: FIXED_NOW });

    assert.equal(ashJob.atsPlatform, 'ashby');
    assert.equal(ashJob.remoteType, 'remote');
    assert.equal(ashJob.employmentType, 'Full-time');
    assert.equal(ashJob.salaryMin, 190000);
    assert.equal(ashJob.salaryMax, 240000);
    assert.ok(ashJob.techStackTags.includes('TypeScript'));
    assert.ok(ashJob.techStackTags.includes('PostgreSQL'));

    // 4. SmartRecruiters (with detail pagination mock)
    const srFetch = async (url) => {
        if (url.includes('offset=0')) {
            return jsonResponse({
                totalFound: 2,
                content: [{
                    id: 'sr-1',
                    name: 'Cloud Security Engineer',
                    company: { identifier: 'BoschGroup', name: 'Bosch Group' },
                    releasedDate: '2026-12-01T08:00:00Z',
                    location: { city: 'Munich', country: 'de', remote: false, hybrid: true },
                    function: { label: 'Engineering' },
                    typeOfEmployment: { label: 'Full-time' },
                }],
            });
        }
        if (url.includes('offset=1')) {
            return jsonResponse({ totalFound: 2, content: [] });
        }
        if (url.endsWith('/postings/sr-1')) {
            return jsonResponse({
                id: 'sr-1',
                applyUrl: 'https://jobs.smartrecruiters.com/BoschGroup/sr-1?oga=true',
                jobAd: {
                    sections: {
                        jobDescription: { title: 'Job Description', text: '<p>Terraform, Docker, AWS security. EUR 85,000 - 110,000.</p>' },
                    },
                },
            });
        }
        throw new Error(`Unexpected SR URL: ${url}`);
    };
    const srJobs = await fetchSmartRecruitersJobs(
        resolveTarget({ platform: 'smartrecruiters', companySlug: 'BoschGroup' }),
        { fetchImpl: srFetch, sleepImpl: noopSleep, now: FIXED_NOW, maxJobsPerCompany: 5 }
    );
    assert.equal(srJobs.length, 1);
    assert.equal(srJobs[0].atsPlatform, 'smartrecruiters');
    assert.equal(srJobs[0].remoteType, 'hybrid');
    assert.equal(srJobs[0].salaryMin, 85000);
    assert.equal(srJobs[0].salaryCurrency, 'EUR');
    assert.ok(srJobs[0].techStackTags.includes('Terraform'));

    // 5. Workday (POST pagination + detail GET mock)
    const wdRequests = [];
    const wdFetch = async (url, opts) => {
        wdRequests.push({ url, method: opts.method, body: opts.body });
        if (opts.method === 'POST') {
            const parsed = JSON.parse(opts.body);
            if (parsed.offset === 0) {
                return jsonResponse({
                    total: 2,
                    jobPostings: [
                        {
                            title: 'CUDA Inference Architect',
                            externalPath: '/job/Santa-Clara/CUDA-Architect_JR100',
                            locationsText: 'US, CA, Santa Clara',
                            postedOn: 'Posted 2 Days Ago',
                            bulletFields: ['JR100'],
                        },
                        {
                            title: 'Senior Python Systems Engineer',
                            externalPath: '/job/Remote/Python-Systems_JR101',
                            locationsText: 'US, Remote',
                            postedOn: 'Posted Today',
                            bulletFields: ['JR101'],
                        },
                    ],
                });
            }
            return jsonResponse({ total: 2, jobPostings: [] });
        }
        if (url.includes('JR100')) {
            return jsonResponse({
                jobPostingInfo: {
                    id: 'wd-id-100',
                    jobReqId: 'JR100',
                    title: 'CUDA Inference Architect',
                    location: 'US, CA, Santa Clara',
                    timeType: 'Full time',
                    startDate: '2026-12-04',
                    externalUrl: 'https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite/job/Santa-Clara/CUDA-Architect_JR100',
                    jobDescription: '<p>C++ and CUDA kernel optimization for PyTorch & Triton. $240,000 - $340,000.</p>',
                },
            });
        }
        if (url.includes('JR101')) {
            return jsonResponse({
                jobPostingInfo: {
                    id: 'wd-id-101',
                    jobReqId: 'JR101',
                    title: 'Senior Python Systems Engineer',
                    location: 'US, Remote',
                    remoteType: 'Remote',
                    timeType: 'Full time',
                    startDate: '2026-12-06',
                    externalUrl: 'https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite/job/Remote/Python-Systems_JR101',
                    jobDescription: '<p>Python, Linux, Kubernetes.</p>',
                },
            });
        }
        throw new Error(`Unexpected WD URL: ${url}`);
    };
    const wdJobs = await fetchWorkdayJobs(
        resolveTarget('https://nvidia.wd5.myworkdayjobs.com/NVIDIAExternalCareerSite'),
        { fetchImpl: wdFetch, sleepImpl: noopSleep, now: FIXED_NOW, maxJobsPerCompany: 5 }
    );
    assert.equal(wdJobs.length, 2);
    assert.equal(wdJobs[0].atsPlatform, 'workday');
    assert.equal(wdJobs[0].salaryMin, 240000);
    assert.ok(wdJobs[0].techStackTags.includes('CUDA'));
    assert.ok(wdJobs[0].techStackTags.includes('Triton'));
    assert.equal(wdJobs[1].remoteType, 'remote');
    assert.equal(wdRequests[0].method, 'POST');

    // Verify all 5 platforms emit every required schema key
    for (const sample of [ghJob, lvJob, ashJob, srJobs[0], wdJobs[0]]) {
        for (const key of requiredKeys) {
            assert.ok(Object.prototype.hasOwnProperty.call(sample, key), `Missing key "${key}" on ${sample.atsPlatform}`);
        }
    }
});

// ============================================================================
// 6. Filters & includeDescription=false Behavior
// ============================================================================

test('Filters enforce keywordInclude, keywordExclude, remoteOnly, locationFilter, and maxJobsPerCompany', async () => {
    const mockFetch = async () => jsonResponse({
        jobs: [
            {
                id: 1,
                title: 'Senior Rust Engineer',
                location: { name: 'Remote - US' },
                content: '<p>Rust, Kubernetes, $200,000 - $250,000</p>',
                absolute_url: 'https://boards.greenhouse.io/demo/jobs/1',
            },
            {
                id: 2,
                title: 'Rust Intern',
                location: { name: 'Remote - US' },
                content: '<p>Summer internship in Rust</p>',
                absolute_url: 'https://boards.greenhouse.io/demo/jobs/2',
            },
            {
                id: 3,
                title: 'Senior Rust Engineer',
                location: { name: 'New York, NY' },
                content: '<p>On-site role in Rust</p>',
                absolute_url: 'https://boards.greenhouse.io/demo/jobs/3',
            },
            {
                id: 4,
                title: 'Account Executive',
                location: { name: 'Remote - US' },
                content: '<p>Enterprise SaaS sales</p>',
                absolute_url: 'https://boards.greenhouse.io/demo/jobs/4',
            },
        ],
    });

    const res = await runAtsJobsScraper(
        {
            targets: [{ platform: 'greenhouse', companySlug: 'demo' }],
            keywordInclude: ['Rust'],
            keywordExclude: ['Intern'],
            remoteOnly: true,
            locationFilter: 'US',
            maxJobsPerCompany: 10,
            includeDescription: false,
        },
        { fetchImpl: mockFetch, sleepImpl: noopSleep, nowImpl: () => FIXED_NOW }
    );

    assert.equal(res.jobs.length, 1);
    assert.equal(res.jobs[0].jobId, 'greenhouse:demo:1');
    // Description stripped as requested, while salary & techStackTags were still extracted!
    assert.equal(res.jobs[0].descriptionText, null);
    assert.equal(res.jobs[0].descriptionMarkdown, null);
    assert.equal(res.jobs[0].salaryMin, 200000);
    assert.ok(res.jobs[0].techStackTags.includes('Rust'));
    assert.ok(res.jobs[0].techStackTags.includes('Kubernetes'));
});

test('matchesJobFilters unit behavior', () => {
    const job = {
        title: 'Staff TypeScript Engineer',
        department: 'Platform',
        location: 'London, UK (Remote)',
        remoteType: 'remote',
        techStackTags: ['TypeScript', 'Node.js'],
        descriptionText: 'Build high-scale APIs.',
    };
    assert.equal(matchesJobFilters(job, { keywordInclude: ['node.js'], remoteOnly: true, locationFilter: 'london' }), true);
    assert.equal(matchesJobFilters(job, { keywordExclude: ['platform'] }), false);
    assert.equal(matchesJobFilters(job, { locationFilter: 'Tokyo' }), false);
});

// ============================================================================
// 7. Apify SDK v3 Lifecycle & Pay-Per-Event (PPE) Charging
// ============================================================================

test('executeActor charges job-scraped ($0.003) per job and stops cleanly when eventChargeLimitReached', async () => {
    const mockFetch = async () => jsonResponse({
        jobs: [
            { id: 10, title: 'Job A', location: { name: 'Remote' }, content: '<p>Python</p>' },
            { id: 11, title: 'Job B', location: { name: 'Remote' }, content: '<p>Rust</p>' },
            { id: 12, title: 'Job C', location: { name: 'Remote' }, content: '<p>TypeScript</p>' },
        ],
    });

    const pushed = [];
    const chargeCalls = [];
    const kv = new Map();
    let initialized = false;
    let exited = false;

    // Simulate Apify PPE budget cap hit on the 2nd job
    const mockActorSdk = {
        init: async () => { initialized = true; },
        getInput: async () => ({ targets: [{ platform: 'greenhouse', companySlug: 'acme' }] }),
        pushData: async (item) => { pushed.push(item); },
        charge: async ({ eventName, count }) => {
            chargeCalls.push({ eventName, count });
            const hitLimit = chargeCalls.length >= 2;
            return { chargedCount: count, eventChargeLimitReached: hitLimit };
        },
        setValue: async (k, v) => { kv.set(k, v); },
        exit: async () => { exited = true; },
    };

    const { billing, jobs } = await executeActor({
        actorSdk: mockActorSdk,
        logger: { info: () => {} },
        fetchImpl: mockFetch,
        sleepImpl: noopSleep,
        nowImpl: () => FIXED_NOW,
    });

    assert.equal(initialized, true);
    assert.equal(exited, true);
    assert.equal(pushed.length, 2);
    assert.equal(jobs.length, 2);
    assert.equal(chargeCalls.length, 2);
    assert.equal(chargeCalls[0].eventName, PPE_EVENT_NAME);
    assert.equal(billing.chargedCount, 2);
    assert.equal(billing.totalChargedUsd, Number((2 * PPE_UNIT_PRICE_USD).toFixed(6)));
    assert.equal(billing.eventChargeLimitReached, true);
    assert.equal(billing.fallbackUsed, false);
    assert.ok(kv.has('OUTPUT'));
});

test('executeActor safely falls back when Actor.charge throws on local/free tier', async () => {
    const mockFetch = async () => jsonResponse([
        { id: 'l1', text: 'Frontend Engineer', categories: { location: 'Remote' }, description: '<p>React</p>' },
    ]);

    const pushed = [];
    const mockActorSdk = {
        init: async () => {},
        getInput: async () => ({ targets: [{ platform: 'lever', companySlug: 'demo' }] }),
        pushData: async (item) => { pushed.push(item); },
        charge: async () => { throw new Error('PPE not enabled in local mode'); },
        setValue: async () => {},
        exit: async () => {},
    };

    const { billing } = await executeActor({
        actorSdk: mockActorSdk,
        logger: { info: () => {} },
        fetchImpl: mockFetch,
        sleepImpl: noopSleep,
        nowImpl: () => FIXED_NOW,
    });

    assert.equal(pushed.length, 1);
    assert.equal(billing.fallbackUsed, true);
    assert.equal(billing.chargedCount, 1);
    assert.equal(billing.totalChargedUsd, 0.003);
});
