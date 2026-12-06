import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
    assertSafeUrl,
    isPrivateOrReservedIp,
    safeFetchHtml,
    SsrfError,
} from '../src/ssrf.js';
import {
    createDnsVerifier,
    identifyMailProvider,
    isDisposableDomain,
} from '../src/dns_verifier.js';
import {
    classifyEmail,
    cleanAndValidateEmail,
    cleanAndValidatePhone,
    decodeCloudflareEmail,
    extractContactsFromHtml,
    extractObfuscatedEmailsFromText,
    getRootDomain,
    mergeSocialCandidates,
    scoreEmail,
} from '../src/extractor.js';
import {
    detectTechStackFromPage,
    mergeTechDetections,
    TECH_SIGNATURES,
} from '../src/tech_stack.js';
import { crawlCompanySite, discoverPriorityLinks } from '../src/crawler.js';
import { enrichCompanySite } from '../src/enricher.js';
import { runActor } from '../src/main.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ACTOR_DIR = resolve(__dirname, '..');

function mockResponse(body, { status = 200, headers = {} } = {}) {
    const normalizedHeaders = new Map(
        Object.entries({ 'content-type': 'text/html; charset=utf-8', ...headers }).map(
            ([k, v]) => [k.toLowerCase(), String(v)]
        )
    );
    return {
        status,
        headers: {
            get: (key) => normalizedHeaders.get(key.toLowerCase()) ?? null,
            forEach: (cb) => {
                for (const [k, v] of normalizedHeaders.entries()) cb(v, k);
            },
        },
        text: async () => body,
    };
}

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

// ---------------------------------------------------------------------------
// 1. SSRF Guard Tests
// ---------------------------------------------------------------------------

test('SSRF: rejects private, loopback, link-local, metadata, and IPv4-mapped IPv6 addresses', () => {
    const blockedIps = [
        '127.0.0.1',
        '127.255.255.254',
        '10.0.0.1',
        '172.16.0.1',
        '172.31.255.255',
        '192.168.1.10',
        '169.254.169.254',
        '100.64.0.1',
        '0.0.0.0',
        '224.0.0.1',
        '255.255.255.255',
        '::1',
        '::',
        'fc00::1',
        'fd00:ec2::254',
        'fe80::1',
        'ff02::1',
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        '::ffff:10.0.0.5',
        '64:ff9b::127.0.0.1',
        'fe80::1%eth0',
    ];
    for (const ip of blockedIps) {
        assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    }

    const allowedIps = ['93.184.216.34', '1.1.1.1', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946'];
    for (const ip of allowedIps) {
        assert.equal(isPrivateOrReservedIp(ip), false, `Expected ${ip} to be allowed`);
    }
});

test('SSRF: rejects non-http(s) schemes, blocked hostnames, credentials, and DNS rebinding', async () => {
    const blockedUrls = [
        'file:///etc/passwd',
        'ftp://example.com/file',
        'gopher://127.0.0.1:6379/_INFO',
        'javascript:alert(1)',
        'http://user:pass@acme.io/',
        'http://localhost:8080/',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://service.internal/',
        'http://169.254.169.254/latest/meta-data/',
        'http://[::1]/admin',
        'http://[fd00:ec2::254]/latest/meta-data/',
        'http://2130706433/', // decimal 127.0.0.1
    ];

    for (const url of blockedUrls) {
        await assert.rejects(
            () => assertSafeUrl(url, { lookupImpl: publicLookup }),
            SsrfError,
            `Expected SSRF rejection for ${url}`
        );
    }

    // DNS rebinding / hostname resolving to AWS metadata IP
    await assert.rejects(
        () => assertSafeUrl('https://rebind.attacker.test/', {
            lookupImpl: async () => [{ address: '169.254.169.254', family: 4 }],
        }),
        SsrfError
    );
});

test('SSRF: blocks redirect hop targeting private/metadata IP before fetching target', async () => {
    const requestedUrls = [];
    const fetchImpl = async (url) => {
        requestedUrls.push(url);
        if (url === 'https://public.acme-demo.io/') {
            return mockResponse('', {
                status: 302,
                headers: { location: 'http://169.254.169.254/latest/meta-data/' },
            });
        }
        throw new Error('Should never fetch metadata IP!');
    };

    await assert.rejects(
        () => safeFetchHtml('https://public.acme-demo.io/', { fetchImpl, lookupImpl: publicLookup }),
        SsrfError
    );
    assert.deepEqual(requestedUrls, ['https://public.acme-demo.io/']);
});

// ---------------------------------------------------------------------------
// 2. HTML Contact Extraction, Obfuscated Emails & Junk Filtering
// ---------------------------------------------------------------------------

test('Extractor: extracts mailto, visible text, obfuscated emails, cfemail, and filters junk', () => {
    // Encode "founder@acmecorp.io" with Cloudflare XOR key 0x2a
    const key = 0x2a;
    const cfHex = key.toString(16).padStart(2, '0')
        + [...'founder@acmecorp.io'].map((ch) => (ch.charCodeAt(0) ^ key).toString(16).padStart(2, '0')).join('');

    assert.equal(decodeCloudflareEmail(cfHex), 'founder@acmecorp.io');

    const html = `
      <!doctype html>
      <html>
        <head>
          <title>Acme Corp | Enterprise Cloud</title>
          <meta name="description" content="Enterprise B2B cloud automation platform." />
          <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Organization",
            "name": "Acme Corp Inc.",
            "description": "Leading B2B SaaS platform for revenue operations.",
            "logo": "https://acmecorp.io/assets/logo.png",
            "email": "mailto:sales@acmecorp.io",
            "telephone": "+1 (415) 555-0199",
            "address": {
              "@type": "PostalAddress",
              "streetAddress": "548 Market St",
              "addressLocality": "San Francisco",
              "addressRegion": "CA",
              "postalCode": "94104",
              "addressCountry": "US"
            },
            "sameAs": [
              "https://www.linkedin.com/company/acmecorp",
              "https://x.com/acmecorp"
            ]
          }
          </script>
        </head>
        <body>
          <img src="/img/hero@2x.png" alt="hero@2x.png" />
          <p>Reach us at <a href="mailto:hello@acmecorp.io?subject=Demo">hello</a> or support [at] acmecorp [dot] io.</p>
          <p>Press inquiries: press(at)acmecorp.io | Personal: alice.chen (at) acmecorp (dot) io</p>
          <p>Protected: <span data-cfemail="${cfHex}">[email protected]</span></p>
          <p>Junk strings: logo@3x.webp, 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c@ingest.sentry.io, bot@sentry-next.wixpress.com, test@example.com, john@doe.com</p>
          <p>Disposable: throwaway@mailinator.com</p>
          <p>Call <a href="tel:+1-415-555-0199">+1 415 555 0199</a> or UK office +44 20 7946 0958.</p>
          <p>Published 2026-04-12, copyright 2020-2026, version 1.2.3.4, fake 000-000-0000.</p>
          <footer>
            <a href="https://twitter.com/intent/tweet?text=hi">Share</a>
            <a href="https://www.facebook.com/sharer/sharer.php?u=https://acmecorp.io">Share FB</a>
            <a href="https://www.linkedin.com/in/alice-chen">Alice LinkedIn</a>
            <a href="https://github.com/acmecorp">GitHub</a>
            <a href="https://www.youtube.com/@acmecorp">YouTube</a>
            <a href="https://www.instagram.com/acmecorp">Instagram</a>
            <a href="https://www.tiktok.com/@acmecorp">TikTok</a>
          </footer>
        </body>
      </html>
    `;

    const extracted = extractContactsFromHtml(html, 'https://acmecorp.io/');
    const emails = extracted.emails.map((e) => e.email).sort();

    assert.deepEqual(emails, [
        'alice.chen@acmecorp.io',
        'founder@acmecorp.io',
        'hello@acmecorp.io',
        'press@acmecorp.io',
        'sales@acmecorp.io',
        'support@acmecorp.io',
        'throwaway@mailinator.com',
    ]);

    // Verify junk emails were rejected
    assert.equal(cleanAndValidateEmail('hero@2x.png'), null);
    assert.equal(cleanAndValidateEmail('logo@3x.webp'), null);
    assert.equal(cleanAndValidateEmail('ops@sentry.io'), null);
    assert.equal(cleanAndValidateEmail('foo@sentry-next.wixpress.com'), null);
    assert.equal(cleanAndValidateEmail('user@example.com'), null);

    // Verify phones deduplicated and dates/fakes rejected
    assert.equal(extracted.phones.length, 2);
    assert.ok(extracted.phones.some((p) => p.includes('415') && p.includes('0199')));
    assert.ok(extracted.phones.some((p) => p.includes('7946')));
    assert.equal(cleanAndValidatePhone('2026-04-12', { strictFormatting: true }), null);
    assert.equal(cleanAndValidatePhone('000-000-0000', { strictFormatting: true }), null);

    // Verify JSON-LD company metadata
    assert.equal(extracted.company.name, 'Acme Corp Inc.');
    assert.equal(extracted.company.description, 'Leading B2B SaaS platform for revenue operations.');
    assert.equal(extracted.company.logo, 'https://acmecorp.io/assets/logo.png');
    assert.equal(extracted.company.address, '548 Market St, San Francisco, CA, 94104, US');

    // Verify socials (company LinkedIn ranked above individual /in/, share buttons filtered)
    const { socialLinks } = mergeSocialCandidates(extracted.socialCandidates);
    assert.equal(socialLinks.linkedin, 'https://www.linkedin.com/company/acmecorp');
    assert.equal(socialLinks.twitter_x, 'https://x.com/acmecorp');
    assert.equal(socialLinks.github, 'https://github.com/acmecorp');
    assert.equal(socialLinks.youtube, 'https://www.youtube.com/@acmecorp');
    assert.equal(socialLinks.instagram, 'https://www.instagram.com/acmecorp');
    assert.equal(socialLinks.tiktok, 'https://www.tiktok.com/@acmecorp');
    assert.equal(socialLinks.facebook, null);
});

test('Extractor: obfuscated email parser handles [at], (at), {at}, AT/DOT variations', () => {
    const sample = 'Write to jane.doe [at] rocket-labs [dot] co [dot] uk or sales(at)rocket-labs.io or ops AT rocket-labs DOT com.';
    const found = extractObfuscatedEmailsFromText(sample);
    assert.deepEqual(found.sort(), [
        'jane.doe@rocket-labs.co.uk',
        'ops@rocket-labs.com',
        'sales@rocket-labs.io',
    ]);
});

test('Extractor: classifies emails accurately and ranks best business email first', () => {
    assert.equal(classifyEmail('sales@acme.io'), 'sales');
    assert.equal(classifyEmail('partnerships@acme.io'), 'sales');
    assert.equal(classifyEmail('alice.smith@acme.io'), 'personal_likely');
    assert.equal(classifyEmail('ceo@acme.io'), 'personal_likely');
    assert.equal(classifyEmail('info@acme.io'), 'general');
    assert.equal(classifyEmail('hello@acme.io'), 'general');
    assert.equal(classifyEmail('press@acme.io'), 'press');
    assert.equal(classifyEmail('support@acme.io'), 'support');
    assert.equal(classifyEmail('noreply@acme.io'), 'support');
    assert.equal(classifyEmail('temp@mailinator.com'), 'disposable');

    const salesScore = scoreEmail({ email: 'sales@acme.io', category: 'sales', source: 'mailto', deliverabilityStatus: 'valid_mx' }, 'acme.io');
    const personalScore = scoreEmail({ email: 'alice@acme.io', category: 'personal_likely', source: 'text', deliverabilityStatus: 'valid_mx' }, 'acme.io');
    const generalScore = scoreEmail({ email: 'info@acme.io', category: 'general', source: 'text', deliverabilityStatus: 'valid_mx' }, 'acme.io');
    const noreplyScore = scoreEmail({ email: 'noreply@acme.io', category: 'support', source: 'text', deliverabilityStatus: 'valid_mx' }, 'acme.io');
    const deadSalesScore = scoreEmail({ email: 'sales@dead.io', category: 'sales', source: 'text', deliverabilityStatus: 'no_mx' }, 'acme.io');
    const disposableScore = scoreEmail({ email: 'x@mailinator.com', category: 'disposable', source: 'text', deliverabilityStatus: 'disposable' }, 'acme.io');

    assert.ok(salesScore > personalScore);
    assert.ok(personalScore > generalScore);
    assert.ok(generalScore > noreplyScore);
    assert.ok(generalScore > deadSalesScore);
    assert.ok(noreplyScore > disposableScore);
});

// ---------------------------------------------------------------------------
// 3. Tech-Stack Fingerprinter Tests
// ---------------------------------------------------------------------------

test('TechStack: detects 30+ high-signal B2B/SaaS/e-commerce technologies accurately', () => {
    assert.ok(TECH_SIGNATURES.length >= 45, `Expected >= 45 tech signatures, got ${TECH_SIGNATURES.length}`);

    const saasPage = {
        headers: {
            server: 'cloudflare',
            'cf-ray': '8abc123-SJC',
            'x-vercel-id': 'sfo1::xyz',
            'x-powered-by': 'Next.js',
        },
        html: `
          <html>
            <head>
              <script id="__NEXT_DATA__" type="application/json">{}</script>
              <script src="https://js.stripe.com/v3/"></script>
              <script src="https://js.hs-scripts.com/123456.js"></script>
              <script src="https://widget.intercom.io/widget/abc"></script>
              <script src="https://cdn.segment.com/analytics.js/v1/abc/analytics.min.js"></script>
              <script src="https://us-assets.i.posthog.com/static/array.js"></script>
              <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script>
              <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
              <script src="https://analytics.tiktok.com/i18n/pixel/events.js"></script>
              <script src="https://static.hotjar.com/c/hotjar-1234.js"></script>
              <script src="https://assets.calendly.com/assets/external/widget.js"></script>
              <script src="https://client.crisp.chat/l.js"></script>
              <script src="https://js.driftt.com/include/1234/abc.js"></script>
            </head>
            <body>SaaS Page</body>
          </html>
        `,
    };

    const ecomPage = {
        headers: {
            'x-shopify-stage': 'production',
            'x-amz-cf-id': 'cf123',
        },
        html: `
          <html data-wf-site="1234">
            <head>
              <meta name="generator" content="WordPress 6.5" />
              <link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css" />
              <script src="https://cdn.shopify.com/s/files/1/shop.js"></script>
              <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
              <script src="https://pi.pardot.com/pd.js"></script>
              <script src="https://static.zdassets.com/ekr/snippet.js"></script>
            </head>
            <body>Store Page</body>
          </html>
        `,
    };

    const d1 = detectTechStackFromPage(saasPage);
    const d2 = detectTechStackFromPage(ecomPage);
    const merged = mergeTechDetections([d1, d2]);

    const expected = [
        'Cloudflare',
        'Vercel',
        'Next.js',
        'Stripe',
        'HubSpot',
        'Intercom',
        'Segment',
        'PostHog',
        'Google Analytics 4',
        'Meta Pixel',
        'TikTok Pixel',
        'Hotjar',
        'Calendly',
        'Crisp',
        'Drift',
        'Shopify',
        'AWS CloudFront',
        'Webflow',
        'WordPress',
        'WooCommerce',
        'Klaviyo',
        'Salesforce',
        'Zendesk',
    ];

    for (const tech of expected) {
        assert.ok(merged.techStack.includes(tech), `Expected tech stack to include ${tech}`);
    }
});

// ---------------------------------------------------------------------------
// 4. DNS Verification & Mail Provider Classification Tests (Mocked)
// ---------------------------------------------------------------------------

test('DNS Verifier: identifies mail providers, SPF/DMARC, no_mx, disposable, skipped, and caches results', async () => {
    assert.equal(identifyMailProvider(['aspmx.l.google.com']), 'Google Workspace');
    assert.equal(identifyMailProvider(['acme-com.mail.protection.outlook.com']), 'Microsoft 365');
    assert.equal(identifyMailProvider(['mxa-001234.gslb.pphosted.com']), 'Proofpoint');
    assert.equal(identifyMailProvider(['us-smtp-inbound-1.mimecast.com']), 'Mimecast');
    assert.equal(identifyMailProvider(['mx.zoho.com']), 'Zoho');
    assert.equal(identifyMailProvider(['in1-smtp.messagingengine.com']), 'Fastmail');
    assert.equal(identifyMailProvider(['mail.acme-private.net']), 'Custom');
    assert.equal(isDisposableDomain('mailinator.com'), true);
    assert.equal(isDisposableDomain('stripe.com'), false);

    let mxCalls = 0;
    const mockDns = {
        resolveMx: async (domain) => {
            mxCalls += 1;
            if (domain === 'google-biz.io') return [{ exchange: 'aspmx.l.google.com', priority: 1 }];
            if (domain === 'nullmx.io') return [{ exchange: '.', priority: 0 }];
            const err = new Error('ENODATA');
            err.code = 'ENODATA';
            throw err;
        },
        resolveTxt: async (name) => {
            if (name === 'google-biz.io') return [['v=spf1 include:_spf.google.com ~all']];
            if (name === '_dmarc.google-biz.io') return [['v=DMARC1; p=reject; rua=mailto:dmarc@google-biz.io']];
            const err = new Error('ENODATA');
            err.code = 'ENODATA';
            throw err;
        },
    };

    const verifier = createDnsVerifier({ dnsImpl: mockDns, enabled: true });

    const valid = await verifier.verifyDomain('google-biz.io');
    assert.equal(valid.deliverabilityStatus, 'valid_mx');
    assert.equal(valid.mailProvider, 'Google Workspace');
    assert.equal(valid.mxValid, true);
    assert.equal(valid.hasSpf, true);
    assert.equal(valid.hasDmarc, true);

    // Second call hits cache (no additional resolveMx call)
    await verifier.verifyDomain('google-biz.io');
    assert.equal(mxCalls, 1);

    // Null MX (RFC 7505 ".") treated as no_mx
    const nullMx = await verifier.verifyDomain('nullmx.io');
    assert.equal(nullMx.deliverabilityStatus, 'no_mx');
    assert.equal(nullMx.mxValid, false);

    // ENODATA treated as no_mx
    const missing = await verifier.verifyDomain('dead-domain.io');
    assert.equal(missing.deliverabilityStatus, 'no_mx');
    assert.equal(missing.mxValid, false);

    // Disposable short-circuits without DNS call
    const beforeDisposable = mxCalls;
    const disposable = await verifier.verifyDomain('yopmail.com');
    assert.equal(disposable.deliverabilityStatus, 'disposable');
    assert.equal(mxCalls, beforeDisposable);

    // Disabled verifier returns skipped
    const skippedVerifier = createDnsVerifier({ dnsImpl: mockDns, enabled: false });
    const skipped = await skippedVerifier.verifyDomain('google-biz.io');
    assert.equal(skipped.deliverabilityStatus, 'skipped');
    assert.equal(skipped.mxValid, null);
});

// ---------------------------------------------------------------------------
// 5. Multi-Page Crawler Prioritization & Root-Domain Isolation
// ---------------------------------------------------------------------------

test('Crawler: prioritizes high-signal contact pages strictly within the same root domain', async () => {
    assert.equal(getRootDomain('www.app.acme.co.uk'), 'acme.co.uk');
    assert.equal(getRootDomain('docs.stripe.com'), 'stripe.com');

    const homeHtml = `
      <html><body>
        <a href="/blog/2026/news">Blog</a>
        <a href="/contact-us">Contact Us</a>
        <a href="/about">About</a>
        <a href="/team">Leadership Team</a>
        <a href="/impressum">Impressum</a>
        <a href="/brochure.pdf">PDF</a>
        <a href="https://external-partner.com/contact">External Contact</a>
      </body></html>
    `;

    const links = discoverPriorityLinks(homeHtml, 'https://acme.io/', 'acme.io');
    const urls = links.map((l) => l.url);
    assert.equal(urls[0], 'https://acme.io/contact-us');
    assert.ok(urls.includes('https://acme.io/impressum'));
    assert.ok(urls.includes('https://acme.io/about'));
    assert.ok(urls.includes('https://acme.io/team'));
    assert.ok(!urls.some((u) => u.includes('external-partner.com')));
    assert.ok(!urls.some((u) => u.endsWith('.pdf')));

    // Crawl with maxPagesPerSite = 3
    const pagesByUrl = {
        'https://acme.io/': mockResponse(homeHtml),
        'https://acme.io/contact-us': mockResponse('<html><body><a href="mailto:sales@acme.io">Sales</a></body></html>'),
        'https://acme.io/impressum': mockResponse('<html><body>Impressum: legal@acme.io</body></html>'),
        'https://acme.io/about': mockResponse('<html><body>About page</body></html>'),
    };
    const crawl = await crawlCompanySite('acme.io', {
        maxPagesPerSite: 3,
        lookupImpl: publicLookup,
        fetchImpl: async (url) => pagesByUrl[url] || mockResponse('Not Found', { status: 404 }),
    });

    assert.equal(crawl.pages.length, 3);
    assert.equal(crawl.pages[0].url, 'https://acme.io/');
    assert.ok(crawl.pages.some((p) => p.url === 'https://acme.io/contact-us'));
});

// ---------------------------------------------------------------------------
// 6. End-to-End Actor Execution & Pay-Per-Event (PPE) Charging Tests
// ---------------------------------------------------------------------------

test('Actor main.js: charges site-enriched ($0.0025) only for enriched sites, handles SSRF & PPE budget stop', async () => {
    const mockPages = {
        'https://alpha.io/': mockResponse(
            '<html><head><script src="https://js.stripe.com/v3/"></script></head><body><a href="/contact">Contact</a></body></html>',
            { headers: { server: 'cloudflare', 'cf-ray': '123' } }
        ),
        'https://alpha.io/contact': mockResponse(
            '<html><body><a href="mailto:sales@alpha.io">Email Sales</a></body></html>'
        ),
        'https://beta.io/': mockResponse(
            '<html><body><p>Email: founders [at] beta [dot] io</p></body></html>'
        ),
    };

    const mockDns = {
        resolveMx: async () => [{ exchange: 'aspmx.l.google.com', priority: 10 }],
        resolveTxt: async (name) => (
            name.startsWith('_dmarc.')
                ? [['v=DMARC1; p=none']]
                : [['v=spf1 include:_spf.google.com ~all']]
        ),
    };

    const pushed = [];
    const charges = [];
    let kvOutput = null;
    let exitedMsg = null;

    const mockActor = {
        init: async () => {},
        getInput: async () => ({
            domains: ['https://alpha.io', 'http://169.254.169.254/latest/meta-data/', 'https://beta.io'],
            maxPagesPerSite: 3,
            verifyEmailsDns: true,
            detectTechStack: true,
            concurrency: 1,
        }),
        pushData: async (item) => { pushed.push(item); },
        charge: async (payload) => {
            charges.push(payload);
            return { eventChargeLimitReached: false };
        },
        setValue: async (key, val) => {
            if (key === 'OUTPUT') kvOutput = val;
        },
        exit: async (msg) => { exitedMsg = msg; },
    };

    const outcome = await runActor({
        actor: mockActor,
        lookupImpl: publicLookup,
        dnsImpl: mockDns,
        fetchImpl: async (url) => mockPages[url] || mockResponse('', { status: 404 }),
        logger: { info: () => {}, warning: () => {}, error: () => {}, debug: () => {} },
    });

    assert.equal(pushed.length, 3);
    assert.equal(outcome.summary.enrichedCount, 2);
    assert.equal(outcome.summary.ssrfBlockedCount, 1);

    // Charged ONLY for the 2 successfully enriched sites (NOT the SSRF-blocked site)
    assert.equal(charges.length, 2);
    assert.deepEqual(charges[0], { eventName: 'site-enriched', count: 1 });
    assert.equal(outcome.billing.chargedCount, 2);
    assert.equal(outcome.billing.totalChargedUsd, 0.005);
    assert.equal(outcome.billing.mode, 'apify-sdk');

    const alphaRecord = pushed.find((r) => r.domain === 'alpha.io');
    assert.equal(alphaRecord.primaryEmail, 'sales@alpha.io');
    assert.equal(alphaRecord.primaryEmailCategory, 'sales');
    assert.equal(alphaRecord.primaryEmailStatus, 'valid_mx');
    assert.equal(alphaRecord.mailProvider, 'Google Workspace');
    assert.ok(alphaRecord.techStack.includes('Stripe'));
    assert.ok(alphaRecord.techStack.includes('Cloudflare'));

    const blockedRecord = pushed.find((r) => r.status === 'blocked_ssrf');
    assert.ok(blockedRecord);
    assert.ok(kvOutput && kvOutput.billing.totalChargedUsd === 0.005);
    assert.ok(exitedMsg && exitedMsg.includes('Enriched 2/3'));
});

test('Actor main.js: falls back safely when Actor.charge throws locally and stops on budget cap', async () => {
    const mockActorFallback = {
        init: async () => {},
        getInput: async () => ({
            urls: ['https://alpha.io'],
            maxPagesPerSite: 1,
            verifyEmailsDns: false,
            detectTechStack: false,
        }),
        pushData: async () => {},
        charge: async () => {
            throw new Error('Charging not enabled locally');
        },
        setValue: async () => {},
        exit: async () => {},
    };

    const res1 = await runActor({
        actor: mockActorFallback,
        lookupImpl: publicLookup,
        fetchImpl: async () => mockResponse('<html><body>hi@alpha.io</body></html>'),
        logger: { info: () => {}, warning: () => {}, error: () => {}, debug: () => {} },
    });
    assert.equal(res1.billing.mode, 'local-fallback');
    assert.equal(res1.billing.chargedCount, 1);
    assert.equal(res1.billing.totalChargedUsd, 0.0025);

    // Test early stop when eventChargeLimitReached is true
    const pushedBudget = [];
    const mockActorBudget = {
        init: async () => {},
        getInput: async () => ({
            domains: ['https://one.io', 'https://two.io', 'https://three.io'],
            maxPagesPerSite: 1,
            concurrency: 1,
            verifyEmailsDns: false,
            detectTechStack: false,
        }),
        pushData: async (item) => { pushedBudget.push(item); },
        charge: async () => ({ eventChargeLimitReached: true }),
        setValue: async () => {},
        exit: async () => {},
    };

    const res2 = await runActor({
        actor: mockActorBudget,
        lookupImpl: publicLookup,
        fetchImpl: async () => mockResponse('<html><body>ok</body></html>'),
        logger: { info: () => {}, warning: () => {}, error: () => {}, debug: () => {} },
    });
    assert.equal(pushedBudget.length, 1);
    assert.equal(res2.summary.stoppedEarlyByBudget, true);
});

// ---------------------------------------------------------------------------
// 7. Apify Store Packaging Schema Verification
// ---------------------------------------------------------------------------

test('Packaging: .actor/actor.json, input_schema.json, and pay_per_event.json match Apify Store v1 spec', () => {
    const actorJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor', 'actor.json'), 'utf8'));
    const inputSchema = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor', 'input_schema.json'), 'utf8'));
    const ppeJson = JSON.parse(readFileSync(join(ACTOR_DIR, '.actor', 'pay_per_event.json'), 'utf8'));
    const dockerfile = readFileSync(join(ACTOR_DIR, 'Dockerfile'), 'utf8');

    assert.equal(actorJson.actorSpecification, 1);
    assert.equal(actorJson.name, 'b2b-contact-enricher');
    assert.equal(actorJson.input, './input_schema.json');
    assert.equal(actorJson.dockerfile, '../Dockerfile');
    assert.ok(actorJson.storages?.dataset?.views?.overview);

    assert.equal(inputSchema.schemaVersion, 1);
    assert.deepEqual(inputSchema.properties.domains.prefill, ['https://stripe.com', 'https://linear.app']);
    assert.equal(inputSchema.properties.maxPagesPerSite.default, 5);
    assert.equal(inputSchema.properties.verifyEmailsDns.default, true);
    assert.equal(inputSchema.properties.detectTechStack.default, true);
    assert.equal(inputSchema.properties.concurrency.default, 5);
    assert.equal(inputSchema.properties.proxyConfiguration.editor, 'proxy');

    assert.equal(ppeJson.pricingModel, 'PAY_PER_EVENT');
    assert.equal(ppeJson.events['site-enriched'].eventPriceUsd, 0.0025);

    assert.match(dockerfile, /^FROM\s+apify\/actor-node:22/m);
    assert.match(dockerfile, /CMD\s+\["node",\s*"src\/main\.js"\]/);
});

test('Enricher: handles disabled DNS & disabled tech stack cleanly', async () => {
    const record = await enrichCompanySite('https://minimal.io', {
        maxPagesPerSite: 1,
        verifyEmailsDns: false,
        detectTechStack: false,
        lookupImpl: publicLookup,
        fetchImpl: async () => mockResponse('<html><body><a href="mailto:hello@minimal.io">Hi</a></body></html>'),
    });

    assert.equal(record.status, 'enriched');
    assert.equal(record.primaryEmail, 'hello@minimal.io');
    assert.equal(record.primaryEmailStatus, 'skipped');
    assert.deepEqual(record.techStack, []);
});
