import test from 'node:test';
import assert from 'node:assert/strict';
import {
    aggregateSubdomainsFromCt,
    normalizeCrtShEntries,
    parseRdapResponse,
} from '../actors/ssl-ct-subdomain-recon-mcp/src/core.js';
import { executeActor } from '../actors/ssl-ct-subdomain-recon-mcp/src/main.js';

const FIXED_NOW_MS = Date.parse('2026-12-06T00:00:00.000Z');

const MOCK_CRT_SH = [
    {
        id: 1001,
        issuer_name: "C=US, O=Let's Encrypt, CN=R10",
        common_name: 'api.example.com',
        name_value: 'api.example.com\n*.api.example.com\nunrelated.other.org',
        not_before: '2026-09-20T00:00:00',
        not_after: '2026-12-19T00:00:00', // 13 days left -> expiring_soon
        serial_number: 'aa11',
    },
    {
        id: 1002,
        issuer_name: "C=US, O=Let's Encrypt, CN=R10",
        common_name: 'api.example.com',
        name_value: 'api.example.com',
        not_before: '2026-06-01T00:00:00',
        not_after: '2026-08-30T00:00:00', // older cert for same host -> should be superseded by 1001
        serial_number: 'aa00',
    },
    {
        id: 1003,
        issuer_name: 'C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1',
        common_name: 'www.example.com',
        name_value: 'www.example.com\nexample.com',
        not_before: '2026-05-01T00:00:00',
        not_after: '2027-05-01T00:00:00', // active
        serial_number: 'bb22',
    },
    {
        id: 1004,
        issuer_name: 'C=US, O=DigiCert Inc, CN=DigiCert Global G2',
        common_name: 'legacy.example.com',
        name_value: 'legacy.example.com',
        not_before: '2024-01-01T00:00:00',
        not_after: '2025-01-01T00:00:00', // expired
        serial_number: 'cc33',
    },
];

const MOCK_CERTSPOTTER = [
    {
        id: 'cs-1',
        dns_names: ['portal.example.com', 'example.com'],
        issuer: { friendly_name: 'Google Trust Services', name: 'O=Google Trust Services LLC, CN=WE1' },
        not_before: '2026-11-01T00:00:00Z',
        not_after: '2027-02-01T00:00:00Z',
        cert_sha256: 'deadbeef00112233445566778899aabb',
    },
];

const MOCK_RDAP = {
    ldhName: 'EXAMPLE.COM',
    handle: '2336799_DOMAIN_COM-VRSN',
    status: ['client delete prohibited', 'client transfer prohibited'],
    events: [
        { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
        { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
        { eventAction: 'last changed', eventDate: '2026-08-14T07:01:38Z' },
    ],
    entities: [
        {
            roles: ['registrar'],
            vcardArray: ['vcard', [['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
        },
    ],
    nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }, { ldhName: 'B.IANA-SERVERS.NET' }],
    secureDNS: { delegationSigned: true },
};

function makeResponse(data, status = 200) {
    return {
        ok: status >= 200 && status < 300,
        status,
        text: async () => JSON.stringify(data),
    };
}

test('aggregateSubdomainsFromCt deduplicates SANs, filters out-of-scope, classifies expiry & issuers', () => {
    const normalized = normalizeCrtShEntries(MOCK_CRT_SH);
    const agg = aggregateSubdomainsFromCt(normalized, {
        rootDomain: 'example.com',
        nowMs: FIXED_NOW_MS,
        expiryWarningDays: 30,
        includeExpired: false,
        maxSubdomains: 50,
    });

    // Unique in-scope: api.example.com, *.api.example.com, www.example.com, example.com, legacy.example.com (expired)
    assert.equal(agg.stats.totalUniqueHostnames, 5);
    assert.equal(agg.stats.expiringSoonCount, 2);
    assert.equal(agg.stats.activeCount, 2);
    assert.equal(agg.stats.expiredCount, 1);
    assert.equal(agg.stats.wildcardCount, 1);
    assert.equal(agg.subdomains.length, 4); // expired excluded

    // Expiring soon prioritized first
    assert.equal(agg.subdomains[0].expiryStatus, 'expiring_soon');
    assert.equal(agg.subdomains[0].daysUntilExpiry, 13);

    // api.example.com deduped across 2 certs, keeping latest cert
    const apiHost = agg.subdomains.find((h) => h.hostname === 'api.example.com');
    assert.equal(apiHost.certificateCount, 2);
    assert.equal(apiHost.serialNumber, 'aa11');
});

test('parseRdapResponse extracts registrar, DNSSEC, nameservers and expiry days', () => {
    const rdap = parseRdapResponse(MOCK_RDAP, FIXED_NOW_MS);
    assert.equal(rdap.available, true);
    assert.equal(rdap.registrar, 'RESERVED-Internet Assigned Numbers Authority');
    assert.equal(rdap.dnssecSigned, true);
    assert.deepEqual(rdap.nameservers, ['a.iana-servers.net', 'b.iana-servers.net']);
    assert.equal(rdap.daysUntilDomainExpiry, 250);
});

test('ssl-ct-subdomain-recon-mcp end-to-end execution + exact PPE billing', async () => {
    const mockFetch = async (url) => {
        if (url.includes('crt.sh')) return makeResponse(MOCK_CRT_SH);
        if (url.includes('rdap.org')) return makeResponse(MOCK_RDAP);
        return makeResponse({}, 404);
    };

    const { result, billing, datasetItems } = await executeActor({
        inMemoryOnly: true,
        forceStandalone: true,
        inputOverride: {
            domains: ['https://Example.com/'],
            includeExpired: false,
            expiryWarningDays: 30,
            includeRdap: true,
            maxSubdomains: 50,
            outputFormat: 'mcp_markdown',
        },
        fetchImpl: mockFetch,
        sleepImpl: async () => {},
        nowImpl: () => FIXED_NOW_MS,
    });

    assert.equal(result.summary.domainsProcessed, 1);
    assert.equal(result.summary.totalSubdomainsReturned, 4);
    assert.equal(result.summary.totalExpiryAlerts, 2);
    assert.equal(datasetItems.length, 5); // 1 domain summary + 4 subdomains
    assert.ok(result.markdown.includes('Expiring Certificate Alerts'));
    assert.ok(result.markdown.includes('api.example.com'));
    assert.ok(result.markdown.includes('DNSSEC Signed**: Yes'));

    // Exact PPE billing:
    // actor-start (0.005) + domain-recon-completed (0.020) + subdomain-discovered (4 * 0.0005 = 0.002) + mcp-bundle-generated (0.010)
    // = 0.037 USD
    assert.equal(billing.byEvent['actor-start'].count, 1);
    assert.equal(billing.byEvent['domain-recon-completed'].count, 1);
    assert.equal(billing.byEvent['subdomain-discovered'].count, 4);
    assert.equal(billing.byEvent['mcp-bundle-generated'].count, 1);
    assert.equal(billing.totalChargedUsd, 0.037);
});

test('ssl-ct-subdomain-recon-mcp gracefully falls back to CertSpotter when crt.sh returns 503', async () => {
    const mockFetch = async (url) => {
        if (url.includes('crt.sh')) return makeResponse({ error: 'overload' }, 503);
        if (url.includes('api.certspotter.com')) return makeResponse(MOCK_CERTSPOTTER);
        if (url.includes('rdap.org')) return makeResponse({}, 500);
        return makeResponse({}, 404);
    };

    const { result } = await executeActor({
        inMemoryOnly: true,
        forceStandalone: true,
        inputOverride: {
            domains: ['example.com'],
            includeRdap: true,
            outputFormat: 'json',
        },
        fetchImpl: mockFetch,
        sleepImpl: async () => {},
        nowImpl: () => FIXED_NOW_MS,
    });

    assert.equal(result.domains[0].ctSource, 'certspotter_fallback');
    assert.equal(result.summary.totalSubdomainsReturned, 2);
    assert.equal(result.domains[0].rdap.available, false);
    assert.equal(result.markdown, null);
});
