import test from 'node:test';
import assert from 'node:assert/strict';
import {
    computePainScore,
    computeRepoHealth,
    extractBountySignals,
    normalizeRelease,
} from '../actors/github-bounty-oss-intel-mcp/src/core.js';
import { executeActor } from '../actors/github-bounty-oss-intel-mcp/src/main.js';

const FIXED_NOW_MS = Date.parse('2026-12-06T00:00:00.000Z');

const MOCK_REPO = {
    full_name: 'acme/devtools',
    description: 'High-performance developer automation framework',
    stargazers_count: 14500,
    forks_count: 820,
    open_issues_count: 120,
    language: 'TypeScript',
    license: { spdx_id: 'MIT' },
    topics: ['typescript', 'automation'],
    archived: false,
    disabled: false,
    pushed_at: '2026-12-04T12:00:00Z',
    html_url: 'https://github.com/acme/devtools',
};

const MOCK_RELEASES = [
    {
        tag_name: 'v4.0.0',
        name: 'v4.0.0 — Major Runtime Overhaul',
        published_at: '2026-11-20T10:00:00Z',
        prerelease: false,
        draft: false,
        author: { login: 'maintainer1' },
        body: '## Highlights\n- Faster worker pool\n- BREAKING CHANGE: Minimum Node.js 20 required\n- Native MCP export',
        html_url: 'https://github.com/acme/devtools/releases/tag/v4.0.0',
        reactions: { total_count: 42 },
    },
    {
        tag_name: 'v4.1.0-draft',
        name: 'Draft release',
        published_at: null,
        prerelease: true,
        draft: true,
        body: 'Work in progress',
        html_url: 'https://github.com/acme/devtools/releases/tag/v4.1.0-draft',
    },
];

const MOCK_ISSUES = [
    {
        number: 101,
        title: 'Support distributed Redis rate limiting',
        state: 'open',
        user: { login: 'hunter1' },
        comments: 12,
        reactions: { total_count: 18, '+1': 14 },
        labels: [{ name: '💎 Bounty' }, { name: 'enhancement' }],
        body: 'Funded via Algora: /bounty $750\nhttps://console.algora.io/bounties/101',
        created_at: '2026-11-10T00:00:00Z',
        updated_at: '2026-12-01T00:00:00Z',
        html_url: 'https://github.com/acme/devtools/issues/101',
    },
    {
        number: 102,
        title: 'Critical memory leak in TLS proxy pool',
        state: 'open',
        user: { login: 'secops' },
        comments: 20,
        reactions: { total_count: 25, '+1': 20 },
        labels: [{ name: 'security' }, { name: 'critical' }],
        body: 'Heap grows unbounded under high concurrency.',
        created_at: '2026-11-18T00:00:00Z',
        updated_at: '2026-12-05T00:00:00Z',
        html_url: 'https://github.com/acme/devtools/issues/102',
    },
    {
        number: 103,
        title: 'PR: fix typo in docs',
        state: 'open',
        pull_request: { url: 'https://api.github.com/repos/acme/devtools/pulls/103' },
        comments: 30,
        reactions: { total_count: 50, '+1': 50 },
        labels: [{ name: 'bounty' }],
        body: '/bounty $999',
    },
    {
        number: 104,
        title: 'Minor CLI color tweak',
        state: 'open',
        user: { login: 'dev2' },
        comments: 1,
        reactions: { total_count: 0, '+1': 0 },
        labels: [{ name: 'good first issue' }],
        body: 'Nicer ANSI colors please',
        html_url: 'https://github.com/acme/devtools/issues/104',
    },
];

const MOCK_SEARCH_BOUNTIES = {
    items: [
        MOCK_ISSUES[0], // duplicate #101 -> should dedupe
        {
            number: 205,
            title: 'Add DuckDB sink connector ($300 reward)',
            state: 'open',
            user: { login: 'dataeng' },
            comments: 4,
            reactions: { total_count: 5, '+1': 4 },
            labels: [{ name: 'reward' }],
            body: 'We are sponsoring 300 USD for a clean DuckDB connector.',
            created_at: '2026-11-28T00:00:00Z',
            updated_at: '2026-12-03T00:00:00Z',
            html_url: 'https://github.com/acme/devtools/issues/205',
        },
    ],
};

function makeGithubResponse(data, status = 200, remaining = 55) {
    const headers = new Map([
        ['x-ratelimit-limit', '60'],
        ['x-ratelimit-remaining', String(remaining)],
        ['x-ratelimit-used', String(60 - remaining)],
        ['x-ratelimit-reset', String(Math.floor(FIXED_NOW_MS / 1000) + 1800)],
    ]);
    return {
        ok: status >= 200 && status < 300,
        status,
        headers,
        json: async () => data,
        text: async () => JSON.stringify(data),
    };
}

test('extractBountySignals parses Algora and labeled USD cash bounties accurately', () => {
    const algora = extractBountySignals(MOCK_ISSUES[0]);
    assert.equal(algora.isBounty, true);
    assert.equal(algora.bountySource, 'algora');
    assert.equal(algora.bountyAmountUsd, 750);
    assert.equal(algora.bountyConfidence, 'high');

    const nonBounty = extractBountySignals(MOCK_ISSUES[1]);
    assert.equal(nonBounty.isBounty, false);
    assert.equal(nonBounty.bountyAmountUsd, null);
});

test('computePainScore ranks security/critical high-reaction issues highest', () => {
    const securityScore = computePainScore(MOCK_ISSUES[1]); // 25*3 + 20*2 + 20*1.5 + 15 = 160
    const featureScore = computePainScore(MOCK_ISSUES[0]);  // 18*3 + 14*2 + 12*1.5 + 0 = 100
    assert.equal(securityScore, 160);
    assert.equal(featureScore, 100);
    assert.ok(securityScore > featureScore);
});

test('normalizeRelease detects breaking changes and extracts bullet highlights', () => {
    const rel = normalizeRelease(MOCK_RELEASES[0], 'acme/devtools');
    assert.equal(rel.hasBreakingChanges, true);
    assert.equal(rel.highlights.length, 3);
    assert.equal(rel.tagName, 'v4.0.0');
});

test('computeRepoHealth returns Grade A for active, well-maintained repo', () => {
    const rels = [normalizeRelease(MOCK_RELEASES[0], 'acme/devtools')];
    const health = computeRepoHealth(MOCK_REPO, rels, FIXED_NOW_MS);
    assert.equal(health.healthScore, 100);
    assert.equal(health.healthGrade, 'A');
});

test('github-bounty-oss-intel-mcp end-to-end execution, dedupe, Markdown & exact PPE billing', async () => {
    const mockFetch = async (url) => {
        if (url.endsWith('/repos/acme/devtools')) return makeGithubResponse(MOCK_REPO, 200, 59);
        if (url.includes('/repos/acme/devtools/releases')) return makeGithubResponse(MOCK_RELEASES, 200, 58);
        if (url.includes('/repos/acme/devtools/issues')) return makeGithubResponse(MOCK_ISSUES, 200, 57);
        if (url.includes('/search/issues')) return makeGithubResponse(MOCK_SEARCH_BOUNTIES, 200, 56);
        return makeGithubResponse({}, 404, 55);
    };

    const { result, billing, datasetItems } = await executeActor({
        inMemoryOnly: true,
        forceStandalone: true,
        inputOverride: {
            repos: ['https://github.com/acme/devtools'],
            mode: 'full',
            maxItemsPerRepo: 10,
            minReactions: 2,
            outputFormat: 'mcp_markdown',
        },
        fetchImpl: mockFetch,
        sleepImpl: async () => {},
        nowImpl: () => FIXED_NOW_MS,
    });

    // PR #103 excluded; #101 deduped; #104 filtered out (< 2 reactions); draft release excluded
    // Bounties: #101 ($750) + #205 ($300) = 2 ($1,050)
    // Pain points (>=2 reactions): #102, #101, #205 = 3
    // Releases: v4.0.0 = 1
    // Total intel items: 2 + 3 + 1 = 6; + 1 repo_health = 7 dataset records
    assert.equal(result.summary.reposProcessed, 1);
    assert.equal(result.summary.bountiesFound, 2);
    assert.equal(result.summary.totalBountyValueUsd, 1050);
    assert.equal(result.summary.painPointsFound, 3);
    assert.equal(result.summary.releasesFound, 1);
    assert.equal(datasetItems.length, 7);
    assert.equal(result.rateLimit.remaining, 56);

    assert.ok(result.markdown.includes('$1,050'));
    assert.ok(result.markdown.includes('Critical memory leak'));
    assert.ok(result.markdown.includes('| [v4.0.0]'));
    assert.ok(result.markdown.includes('| YES |'));

    // Exact PPE billing:
    // actor-start (0.005) + repo-analyzed (0.015) + intel-item-extracted (6 * 0.002 = 0.012) + mcp-bundle-generated (0.010)
    // = 0.042 USD
    assert.equal(billing.byEvent['actor-start'].count, 1);
    assert.equal(billing.byEvent['repo-analyzed'].count, 1);
    assert.equal(billing.byEvent['intel-item-extracted'].count, 6);
    assert.equal(billing.byEvent['mcp-bundle-generated'].count, 1);
    assert.equal(billing.totalChargedUsd, 0.042);
});

test('github-bounty-oss-intel-mcp handles HTTP 403 rate limit gracefully without crashing', async () => {
    const mockFetch = async () => makeGithubResponse({ message: 'API rate limit exceeded' }, 403, 0);

    const { result } = await executeActor({
        inMemoryOnly: true,
        forceStandalone: true,
        inputOverride: {
            repos: ['acme/devtools'],
            mode: 'bounties',
            outputFormat: 'json',
        },
        fetchImpl: mockFetch,
        sleepImpl: async () => {},
        nowImpl: () => FIXED_NOW_MS,
    });

    assert.equal(result.rateLimit.rateLimited, true);
    assert.equal(result.rateLimit.remaining, 0);
    assert.equal(result.summary.reposProcessed, 0);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0].error, /rate limit/i);
});
