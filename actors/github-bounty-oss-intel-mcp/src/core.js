/**
 * Core business logic for `github-bounty-oss-intel-mcp`.
 * Pure, dependency-injectable GitHub official REST API intelligence engine for:
 *  - Cash bounty detection (Algora, Polar, IssueHunt, labels, USD regex parsing)
 *  - High-reaction pain-point issue scoring & ranking
 *  - Release velocity & breaking-change detection
 *  - Repository health scoring & transparent rate-limit telemetry
 */

export const GITHUB_API_BASE = 'https://api.github.com';
export const USER_AGENT = 'ApifyGithubBountyOssIntelMcp/1.0 (+https://apify.com)';
const REPO_REGEX = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const BOUNTY_LABEL_KEYWORDS = [
    'bounty',
    'reward',
    'algora',
    'polar',
    'issuehunt',
    'gitcoin',
    'opire',
    'funded',
    'cash',
    'paid',
    '💎',
];

const SEVERITY_LABEL_WEIGHTS = [
    { match: /security|cve|vuln/i, weight: 15 },
    { match: /critical|blocker|p0|sev-?1/i, weight: 12 },
    { match: /regression|crash|data[- ]?loss/i, weight: 10 },
    { match: /bug|defect/i, weight: 6 },
    { match: /performance|memory|leak|slow/i, weight: 5 },
    { match: /high[- ]?priority|p1|urgent/i, weight: 6 },
];

function clampInt(value, fallback, min, max) {
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
}

export function normalizeRepoSlug(raw) {
    let cleaned = String(raw || '').trim();
    cleaned = cleaned.replace(/^https?:\/\/github\.com\//i, '');
    cleaned = cleaned.replace(/\.git$/i, '');
    cleaned = cleaned.replace(/^\/+|\/+$/g, '');
    const parts = cleaned.split('/');
    if (parts.length >= 2) {
        cleaned = `${parts[0]}/${parts[1]}`;
    }
    if (!REPO_REGEX.test(cleaned)) {
        return null;
    }
    return cleaned;
}

export function normalizeInput(rawInput = {}) {
    const rawRepos = Array.isArray(rawInput.repos) ? rawInput.repos : ['apify/crawlee'];
    const repos = [];
    const invalidRepos = [];

    for (const r of rawRepos) {
        const slug = normalizeRepoSlug(r);
        if (slug) {
            if (!repos.includes(slug)) repos.push(slug);
        } else if (String(r || '').trim()) {
            invalidRepos.push(String(r).trim());
        }
    }

    if (repos.length === 0) {
        throw new Error('Input "repos" must contain at least one valid "owner/repo" slug.');
    }

    const allowedModes = new Set(['bounties', 'releases', 'pain_points', 'full']);
    const allowedFormats = new Set(['json', 'mcp_markdown', 'both']);
    const token = String(rawInput.githubToken || process.env.GITHUB_TOKEN || '').trim();

    return {
        repos,
        invalidRepos,
        mode: allowedModes.has(rawInput.mode) ? rawInput.mode : 'full',
        maxItemsPerRepo: clampInt(rawInput.maxItemsPerRepo, 20, 1, 100),
        minReactions: clampInt(rawInput.minReactions, 1, 0, 1000),
        githubToken: token || null,
        outputFormat: allowedFormats.has(rawInput.outputFormat) ? rawInput.outputFormat : 'mcp_markdown',
    };
}

export function extractRateLimitFromHeaders(headers, state) {
    if (!headers || typeof headers.get !== 'function') return;
    const limit = Number(headers.get('x-ratelimit-limit'));
    const remaining = Number(headers.get('x-ratelimit-remaining'));
    const used = Number(headers.get('x-ratelimit-used'));
    const resetEpoch = Number(headers.get('x-ratelimit-reset'));

    if (Number.isFinite(limit) && limit > 0) state.limit = limit;
    if (Number.isFinite(remaining) && remaining >= 0) state.remaining = remaining;
    if (Number.isFinite(used) && used >= 0) state.used = used;
    if (Number.isFinite(resetEpoch) && resetEpoch > 0) {
        state.resetAt = new Date(resetEpoch * 1000).toISOString();
    }
    if (remaining === 0) {
        state.rateLimited = true;
    }
}

export async function githubGetJson(url, {
    githubToken = null,
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    rateLimitState,
    timeoutMs = 20000,
} = {}) {
    const headers = {
        'User-Agent': USER_AGENT,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
    };
    if (githubToken) {
        headers.Authorization = `Bearer ${githubToken}`;
    }

    for (let attempt = 0; attempt <= 2; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const response = await fetchImpl(url, {
                method: 'GET',
                headers,
                signal: controller.signal,
            });
            clearTimeout(timer);
            extractRateLimitFromHeaders(response.headers, rateLimitState);

            if (response.ok) {
                return { ok: true, status: response.status, data: await response.json() };
            }

            const bodyText = await response.text().catch(() => '');
            const isRateLimit = (response.status === 403 || response.status === 429)
                && (rateLimitState.remaining === 0 || /rate limit|secondary rate limit/i.test(bodyText));

            if (isRateLimit) {
                rateLimitState.rateLimited = true;
                return {
                    ok: false,
                    status: response.status,
                    rateLimited: true,
                    error: `GitHub API rate limit reached (HTTP ${response.status}; reset at ${rateLimitState.resetAt || 'unknown'}). Provide githubToken for 5,000 req/hr.`,
                };
            }

            if (response.status >= 500 && attempt < 2) {
                await sleepImpl(500 * (2 ** attempt));
                continue;
            }

            return {
                ok: false,
                status: response.status,
                rateLimited: false,
                error: `GitHub API HTTP ${response.status} for ${url}`,
            };
        } catch (err) {
            clearTimeout(timer);
            if (attempt < 2) {
                await sleepImpl(500 * (2 ** attempt));
                continue;
            }
            return {
                ok: false,
                status: 0,
                rateLimited: false,
                error: err.message,
            };
        }
    }

    return { ok: false, status: 0, rateLimited: false, error: 'Request failed after retries' };
}

export function extractBountySignals(issue) {
    const labels = (Array.isArray(issue.labels) ? issue.labels : [])
        .map((l) => (typeof l === 'string' ? l : l?.name || ''))
        .filter(Boolean);
    const title = String(issue.title || '');
    const body = String(issue.body || '');

    const matchedLabels = labels.filter((label) => {
        const lower = label.toLowerCase();
        return BOUNTY_LABEL_KEYWORDS.some((kw) => lower.includes(kw))
            || /\$\s*\d{2,6}/.test(label);
    });

    let bountySource = null;
    if (/algora\.io\/bounties|\/bounty\s+\$?\d+/i.test(body) || labels.some((l) => /algora/i.test(l))) {
        bountySource = 'algora';
    } else if (/polar\.sh/i.test(body) || labels.some((l) => /polar/i.test(l))) {
        bountySource = 'polar';
    } else if (/issuehunt\.io/i.test(body)) {
        bountySource = 'issuehunt';
    } else if (/opire\.dev/i.test(body)) {
        bountySource = 'opire';
    } else if (matchedLabels.length > 0) {
        bountySource = 'label';
    }

    const extractAmountFromText = (text) => {
        if (!text) return null;
        const patterns = [
            /(?:\/bounty|bounty|reward|prize|💎)\s*[:=-]?\s*(?:\$|USD\s*)(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)/i,
            /(?:\$|USD\s*)(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(?:bounty|reward|USD|USDC|USDT)?/i,
            /(\d{2,6})\s*(?:USD|USDC|USDT)/i,
        ];
        for (const pattern of patterns) {
            const m = text.match(pattern);
            if (m && m[1]) {
                const parsed = Number(m[1].replace(/,/g, ''));
                if (Number.isFinite(parsed) && parsed >= 10 && parsed <= 250000) {
                    return parsed;
                }
            }
        }
        return null;
    };

    const labelAmount = matchedLabels.map(extractAmountFromText).find((v) => v !== null) ?? null;
    const titleHasBountyCue = /bounty|reward|💎|algora|polar|funded/i.test(title) || matchedLabels.length > 0;
    const titleAmount = titleHasBountyCue ? extractAmountFromText(title) : null;
    const bodyHasBountyCue = /\/bounty|algora\.io\/bounties|polar\.sh|bounty|reward|💎/i.test(body) || matchedLabels.length > 0;
    const bodyAmount = bodyHasBountyCue ? extractAmountFromText(body.slice(0, 4000)) : null;

    const bountyAmountUsd = labelAmount ?? titleAmount ?? bodyAmount ?? null;
    if (!bountySource && bountyAmountUsd !== null && (titleHasBountyCue || bodyHasBountyCue)) {
        bountySource = 'body_regex';
    }

    const isBounty = Boolean(bountySource || matchedLabels.length > 0);
    if (!isBounty) {
        return {
            isBounty: false,
            bountyAmountUsd: null,
            bountySource: null,
            bountyConfidence: null,
            matchedLabels: [],
        };
    }

    const bountyConfidence = (bountyAmountUsd !== null && (bountySource === 'algora' || bountySource === 'polar' || matchedLabels.length > 0))
        ? 'high'
        : 'medium';

    return {
        isBounty: true,
        bountyAmountUsd,
        bountySource,
        bountyConfidence,
        matchedLabels,
    };
}

export function computePainScore(issue) {
    const reactions = issue.reactions || {};
    const totalReactions = Number(reactions.total_count || 0);
    const thumbsUp = Number(reactions['+1'] || 0);
    const comments = Number(issue.comments || 0);
    const labels = (Array.isArray(issue.labels) ? issue.labels : [])
        .map((l) => (typeof l === 'string' ? l : l?.name || ''));

    let severityBonus = 0;
    for (const label of labels) {
        for (const rule of SEVERITY_LABEL_WEIGHTS) {
            if (rule.match.test(label)) {
                severityBonus = Math.max(severityBonus, rule.weight);
            }
        }
    }

    const rawScore = (totalReactions * 3) + (thumbsUp * 2) + (comments * 1.5) + severityBonus;
    return Number(rawScore.toFixed(1));
}

export function computeRepoHealth(repoJson, releases = [], nowMs = Date.now()) {
    let score = 0;

    const pushedAtMs = repoJson.pushed_at ? Date.parse(repoJson.pushed_at) : null;
    const daysSinceLastPush = pushedAtMs !== null
        ? Math.max(0, Math.floor((nowMs - pushedAtMs) / 86400000))
        : null;

    if (daysSinceLastPush !== null) {
        if (daysSinceLastPush <= 7) score += 30;
        else if (daysSinceLastPush <= 30) score += 24;
        else if (daysSinceLastPush <= 90) score += 15;
        else if (daysSinceLastPush <= 180) score += 8;
    }

    const stars = Number(repoJson.stargazers_count || 0);
    if (stars >= 10000) score += 20;
    else if (stars >= 1000) score += 16;
    else if (stars >= 100) score += 10;
    else if (stars >= 10) score += 5;

    if (repoJson.license?.spdx_id && repoJson.license.spdx_id !== 'NOASSERTION') {
        score += 10;
    }

    if (!repoJson.archived && !repoJson.disabled) {
        score += 15;
    }

    const recentRelease = releases[0];
    if (recentRelease?.publishedAt) {
        const daysSinceRelease = Math.floor((nowMs - Date.parse(recentRelease.publishedAt)) / 86400000);
        if (daysSinceRelease <= 45) score += 15;
        else if (daysSinceRelease <= 120) score += 10;
        else if (daysSinceRelease <= 365) score += 5;
    }

    const forks = Number(repoJson.forks_count || 0);
    if (forks >= 100) score += 10;
    else if (forks >= 20) score += 6;
    else if (forks >= 5) score += 3;

    const finalScore = Math.min(100, Math.max(0, score));
    const grade = finalScore >= 85 ? 'A'
        : finalScore >= 70 ? 'B'
            : finalScore >= 55 ? 'C'
                : finalScore >= 40 ? 'D' : 'F';

    return {
        healthScore: finalScore,
        healthGrade: grade,
        daysSinceLastPush,
    };
}

export function normalizeRelease(rel, repoSlug) {
    const body = String(rel.body || '');
    const highlights = body
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /^[-*•]\s+/.test(line))
        .map((line) => line.replace(/^[-*•]\s+/, '').trim())
        .slice(0, 6);

    const hasBreakingChanges = /breaking\s*change|⚠️\s*breaking|\bbreaking:/i.test(body);

    return {
        recordType: 'github_release',
        repo: repoSlug,
        tagName: rel.tag_name || null,
        title: rel.name || rel.tag_name || 'Untitled Release',
        publishedAt: rel.published_at || rel.created_at || null,
        prerelease: Boolean(rel.prerelease),
        draft: Boolean(rel.draft),
        author: rel.author?.login || null,
        hasBreakingChanges,
        highlights,
        bountyAmountUsd: null,
        painScore: null,
        reactionsTotal: Number(rel.reactions?.total_count || 0),
        url: rel.html_url || null,
    };
}

export function normalizeIssueRecord(issue, repoSlug, recordType) {
    const labels = (Array.isArray(issue.labels) ? issue.labels : [])
        .map((l) => (typeof l === 'string' ? l : l?.name || ''))
        .filter(Boolean);
    const bounty = extractBountySignals(issue);
    const painScore = computePainScore(issue);

    return {
        recordType,
        repo: repoSlug,
        issueNumber: issue.number,
        title: issue.title || '',
        state: issue.state || 'open',
        author: issue.user?.login || null,
        createdAt: issue.created_at || null,
        updatedAt: issue.updated_at || null,
        commentsCount: Number(issue.comments || 0),
        reactionsTotal: Number(issue.reactions?.total_count || 0),
        thumbsUpCount: Number(issue.reactions?.['+1'] || 0),
        labels,
        painScore,
        isBounty: bounty.isBounty,
        bountyAmountUsd: bounty.bountyAmountUsd,
        bountySource: bounty.bountySource,
        bountyConfidence: bounty.bountyConfidence,
        url: issue.html_url || null,
    };
}

export function renderMarkdownReport(result) {
    const lines = [
        '# GitHub OSS Bounties, Pain Points & Release Intelligence Brief',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Mode**: \`${result.input.mode}\``,
        `- **Repositories Analyzed**: ${result.summary.reposProcessed} / ${result.summary.reposRequested}`,
        `- **Cash Bounties Detected**: ${result.summary.bountiesFound} (Total Identified Value: $${result.summary.totalBountyValueUsd.toLocaleString('en-US')})`,
        `- **High-Signal Pain Points**: ${result.summary.painPointsFound}`,
        `- **Releases Tracked**: ${result.summary.releasesFound}`,
        `- **GitHub API Rate Limit**: ${result.rateLimit.remaining ?? 'N/A'} / ${result.rateLimit.limit ?? 'N/A'} remaining (Authenticated: ${result.rateLimit.authenticated ? 'Yes' : 'No'})`,
        '',
    ];

    for (const repo of result.repositories) {
        lines.push(`## \`${repo.repo}\` — Health Grade ${repo.health.healthGrade} (${repo.health.healthScore}/100)`);
        lines.push('');
        lines.push(
            `**Stars**: ${repo.stars.toLocaleString('en-US')} | **Forks**: ${repo.forks.toLocaleString('en-US')} | **Open Issues**: ${repo.openIssuesCount.toLocaleString('en-US')} | **License**: ${repo.license || 'None'} | **Last Push**: ${repo.health.daysSinceLastPush ?? 'N/A'}d ago`
        );
        lines.push('');

        const bounties = result.records.filter(
            (r) => r.repo === repo.repo && r.recordType === 'github_bounty_issue'
        );
        if (bounties.length > 0) {
            lines.push('### Active Cash Bounties');
            lines.push('');
            lines.push('| Issue | Bounty (USD) | Source | Reactions | Title |');
            lines.push('| :--- | ---: | :--- | ---: | :--- |');
            for (const b of bounties) {
                const amt = b.bountyAmountUsd !== null ? `$${b.bountyAmountUsd.toLocaleString('en-US')}` : 'Unspecified';
                lines.push(`| [#${b.issueNumber}](${b.url}) | ${amt} | ${b.bountySource || 'label'} | ${b.reactionsTotal} | ${b.title.replace(/\|/g, '/')} |`);
            }
            lines.push('');
        }

        const painPoints = result.records.filter(
            (r) => r.repo === repo.repo && r.recordType === 'github_pain_point_issue'
        );
        if (painPoints.length > 0) {
            lines.push('### Top User Pain-Point Issues');
            lines.push('');
            lines.push('| Issue | Pain Score | Reactions | Comments | Title |');
            lines.push('| :--- | ---: | ---: | ---: | :--- |');
            for (const p of painPoints.slice(0, 15)) {
                lines.push(`| [#${p.issueNumber}](${p.url}) | ${p.painScore} | ${p.reactionsTotal} | ${p.commentsCount} | ${p.title.replace(/\|/g, '/')} |`);
            }
            lines.push('');
        }

        const releases = result.records.filter(
            (r) => r.repo === repo.repo && r.recordType === 'github_release'
        );
        if (releases.length > 0) {
            lines.push('### Recent Releases');
            lines.push('');
            lines.push('| Tag | Published | Breaking? | Highlights |');
            lines.push('| :--- | :--- | :--- | :--- |');
            for (const rel of releases.slice(0, 10)) {
                const summary = rel.highlights[0] || rel.title;
                lines.push(
                    `| [${rel.tagName}](${rel.url}) | ${(rel.publishedAt || 'N/A').slice(0, 10)} | ${rel.hasBreakingChanges ? 'YES' : 'No'} | ${summary.slice(0, 100).replace(/\|/g, '/')} |`
                );
            }
            lines.push('');
        }
    }

    if (result.errors.length > 0) {
        lines.push('## Warnings & Rate-Limit Notices');
        lines.push('');
        for (const err of result.errors) {
            lines.push(`- **${err.repo}**: ${err.error}`);
        }
        lines.push('');
    }

    return lines.join('\n').trim() + '\n';
}

export async function runGithubOssIntel(rawInput, {
    fetchImpl = fetch,
    sleepImpl = (ms) => new Promise((r) => setTimeout(r, ms)),
    nowImpl = () => Date.now(),
    onRepoAnalyzed = null,
    onIntelItemExtracted = null,
} = {}) {
    const input = normalizeInput(rawInput);
    const nowMs = nowImpl();
    const rateLimitState = {
        authenticated: Boolean(input.githubToken),
        limit: null,
        remaining: null,
        used: null,
        resetAt: null,
        rateLimited: false,
    };

    const reqOpts = {
        githubToken: input.githubToken,
        fetchImpl,
        sleepImpl,
        rateLimitState,
    };

    const repositories = [];
    const records = [];
    const errors = input.invalidRepos.map((r) => ({
        repo: r,
        error: 'Invalid GitHub repository format; expected "owner/repo".',
    }));

    let bountiesFound = 0;
    let totalBountyValueUsd = 0;
    let painPointsFound = 0;
    let releasesFound = 0;

    const wantReleases = input.mode === 'releases' || input.mode === 'full';
    const wantBounties = input.mode === 'bounties' || input.mode === 'full';
    const wantPainPoints = input.mode === 'pain_points' || input.mode === 'full';

    for (const repoSlug of input.repos) {
        const repoRes = await githubGetJson(`${GITHUB_API_BASE}/repos/${repoSlug}`, reqOpts);
        if (!repoRes.ok) {
            errors.push({ repo: repoSlug, error: repoRes.error });
            if (repoRes.rateLimited) break;
            continue;
        }
        const repoJson = repoRes.data;

        let releases = [];
        if (wantReleases) {
            const relPerPage = Math.min(30, input.maxItemsPerRepo);
            const relRes = await githubGetJson(
                `${GITHUB_API_BASE}/repos/${repoSlug}/releases?per_page=${relPerPage}`,
                reqOpts
            );
            if (relRes.ok && Array.isArray(relRes.data)) {
                releases = relRes.data
                    .filter((r) => !r.draft)
                    .slice(0, input.maxItemsPerRepo)
                    .map((r) => normalizeRelease(r, repoSlug));
            } else if (!relRes.ok) {
                errors.push({ repo: repoSlug, error: `Releases fetch skipped: ${relRes.error}` });
            }
        }

        const openIssuesByNumber = new Map();
        if (wantPainPoints || wantBounties) {
            const issuePerPage = Math.min(100, Math.max(30, input.maxItemsPerRepo * 2));
            const issuesRes = await githubGetJson(
                `${GITHUB_API_BASE}/repos/${repoSlug}/issues?state=open&sort=comments&direction=desc&per_page=${issuePerPage}`,
                reqOpts
            );
            if (issuesRes.ok && Array.isArray(issuesRes.data)) {
                for (const item of issuesRes.data) {
                    if (item && !item.pull_request && item.number) {
                        openIssuesByNumber.set(item.number, item);
                    }
                }
            } else if (!issuesRes.ok) {
                errors.push({ repo: repoSlug, error: `Issues fetch skipped: ${issuesRes.error}` });
            }
        }

        if (wantBounties && !rateLimitState.rateLimited) {
            const q = encodeURIComponent(
                `repo:${repoSlug} is:issue is:open (label:bounty OR label:reward OR label:algora OR bounty in:title)`
            );
            const searchRes = await githubGetJson(
                `${GITHUB_API_BASE}/search/issues?q=${q}&sort=updated&order=desc&per_page=${Math.min(30, input.maxItemsPerRepo)}`,
                reqOpts
            );
            if (searchRes.ok && Array.isArray(searchRes.data?.items)) {
                for (const item of searchRes.data.items) {
                    if (item && !item.pull_request && item.number && !openIssuesByNumber.has(item.number)) {
                        openIssuesByNumber.set(item.number, item);
                    }
                }
            } else if (!searchRes.ok && searchRes.rateLimited) {
                errors.push({ repo: repoSlug, error: `Bounty search skipped due to rate limit: ${searchRes.error}` });
            }
        }

        const allOpenIssues = [...openIssuesByNumber.values()];

        const bountyRecords = wantBounties
            ? allOpenIssues
                .map((issue) => normalizeIssueRecord(issue, repoSlug, 'github_bounty_issue'))
                .filter((rec) => rec.isBounty)
                .sort((a, b) => (b.bountyAmountUsd ?? -1) - (a.bountyAmountUsd ?? -1) || b.painScore - a.painScore)
                .slice(0, input.maxItemsPerRepo)
            : [];

        const painPointRecords = wantPainPoints
            ? allOpenIssues
                .map((issue) => normalizeIssueRecord(issue, repoSlug, 'github_pain_point_issue'))
                .filter((rec) => rec.reactionsTotal >= input.minReactions)
                .sort((a, b) => b.painScore - a.painScore)
                .slice(0, input.maxItemsPerRepo)
            : [];

        const health = computeRepoHealth(repoJson, releases, nowMs);
        const repoBountyUsd = bountyRecords.reduce((sum, b) => sum + (b.bountyAmountUsd || 0), 0);

        const repoProfile = {
            recordType: 'github_repo_health',
            repo: repoSlug,
            title: repoJson.full_name || repoSlug,
            description: repoJson.description || null,
            stars: Number(repoJson.stargazers_count || 0),
            forks: Number(repoJson.forks_count || 0),
            openIssuesCount: Number(repoJson.open_issues_count || 0),
            language: repoJson.language || null,
            license: repoJson.license?.spdx_id || null,
            topics: Array.isArray(repoJson.topics) ? repoJson.topics : [],
            archived: Boolean(repoJson.archived),
            pushedAt: repoJson.pushed_at || null,
            health,
            counts: {
                bounties: bountyRecords.length,
                totalBountyValueUsd: Number(repoBountyUsd.toFixed(2)),
                painPoints: painPointRecords.length,
                releases: releases.length,
            },
            bountyAmountUsd: Number(repoBountyUsd.toFixed(2)),
            painScore: health.healthScore,
            reactionsTotal: Number(repoJson.stargazers_count || 0),
            url: repoJson.html_url || `https://github.com/${repoSlug}`,
        };

        repositories.push(repoProfile);
        records.push(repoProfile);
        if (onRepoAnalyzed) await onRepoAnalyzed(repoProfile);

        for (const item of [...bountyRecords, ...painPointRecords, ...releases]) {
            records.push(item);
            if (onIntelItemExtracted) await onIntelItemExtracted(item);
        }

        bountiesFound += bountyRecords.length;
        totalBountyValueUsd += repoBountyUsd;
        painPointsFound += painPointRecords.length;
        releasesFound += releases.length;
    }

    const result = {
        actor: 'github-bounty-oss-intel-mcp',
        generatedAt: new Date(nowMs).toISOString(),
        input: {
            repos: input.repos,
            mode: input.mode,
            maxItemsPerRepo: input.maxItemsPerRepo,
            minReactions: input.minReactions,
            authenticated: Boolean(input.githubToken),
            outputFormat: input.outputFormat,
        },
        repositories,
        records,
        rateLimit: rateLimitState,
        errors,
        summary: {
            reposRequested: input.repos.length,
            reposProcessed: repositories.length,
            bountiesFound,
            totalBountyValueUsd: Number(totalBountyValueUsd.toFixed(2)),
            painPointsFound,
            releasesFound,
        },
        markdown: null,
    };

    if (input.outputFormat === 'mcp_markdown' || input.outputFormat === 'both') {
        result.markdown = renderMarkdownReport(result);
    }

    return result;
}
