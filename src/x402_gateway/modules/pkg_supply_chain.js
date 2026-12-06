import {
    clampInt,
    fetchJsonSafe,
    formatIsoNow,
    normalizeOutputFormat,
    sanitizeText,
} from './http_utils.js';

export const PKG_SUPPLY_CHAIN_SCHEMA = {
    name: 'pkg_supply_chain_mcp',
    title: 'Open-Source Package Supply-Chain & CVE Risk Auditor',
    description: 'Audit npm and PyPI open-source packages for live CVEs/advisories (OSV.dev), deprecation/yanked status, license risk, maintainer bus factor, version release cadence, 0-100 supply-chain risk score, and LLM-ready Markdown brief.',
    priceUsd: '0.03',
    category: 'security',
    tags: ['supply-chain', 'sbom', 'cve', 'osv', 'npm', 'pypi', 'appsec', 'devsecops', 'mcp'],
    exampleInput: {
        packages: [
            { ecosystem: 'npm', name: 'lodash', version: '4.17.21' },
            { ecosystem: 'pypi', name: 'requests' },
        ],
        includeVulnerabilities: true,
        maxVulnsPerPackage: 10,
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
            packages: {
                type: 'array',
                description: 'Packages to audit (1-10). Each item can be an object { ecosystem: "npm"|"pypi", name, version? } or shorthand "npm:lodash@4.17.21" / "pypi:requests".',
                items: {
                    oneOf: [
                        { type: 'string' },
                        {
                            type: 'object',
                            required: ['name'],
                            properties: {
                                ecosystem: { type: 'string', enum: ['npm', 'pypi', 'PyPI'] },
                                name: { type: 'string' },
                                version: { type: 'string' },
                            },
                        },
                    ],
                },
                minItems: 1,
                maxItems: 10,
            },
            ecosystem: {
                type: 'string',
                enum: ['npm', 'pypi', 'PyPI'],
                description: 'Single-package shorthand ecosystem.',
            },
            name: {
                type: 'string',
                description: 'Single-package shorthand package name.',
            },
            version: {
                type: 'string',
                description: 'Optional pinned version for single-package shorthand.',
            },
            includeVulnerabilities: {
                type: 'boolean',
                description: 'Query OSV.dev for live CVEs and security advisories.',
                default: true,
            },
            maxVulnsPerPackage: {
                type: 'integer',
                description: 'Maximum vulnerabilities returned per package (1-50).',
                minimum: 1,
                maximum: 50,
                default: 15,
            },
            outputFormat: {
                type: 'string',
                enum: ['json', 'mcp_markdown', 'both'],
                default: 'mcp_markdown',
            },
        },
    },
    outputSchema: {
        type: 'object',
        required: ['generatedAt', 'packages', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            packages: { type: 'array', items: { type: 'object' } },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    packagesRequested: { type: 'integer' },
                    packagesAudited: { type: 'integer' },
                    totalVulnerabilities: { type: 'integer' },
                    criticalOrHighVulns: { type: 'integer' },
                    deprecatedCount: { type: 'integer' },
                    avgRiskScore: { type: 'number' },
                },
            },
        },
    },
};

export function normalizePackageSpec(raw) {
    if (typeof raw === 'string') {
        const trimmed = raw.trim();
        let ecosystem = 'npm';
        let rest = trimmed;
        const prefixMatch = trimmed.match(/^(npm|pypi):(.+)$/i);
        if (prefixMatch) {
            ecosystem = prefixMatch[1].toLowerCase();
            rest = prefixMatch[2].trim();
        }
        // Handle scoped npm packages like @scope/pkg@1.2.3
        let name = rest;
        let version = null;
        if (rest.startsWith('@')) {
            const atIdx = rest.indexOf('@', 1);
            if (atIdx !== -1) {
                name = rest.slice(0, atIdx);
                version = rest.slice(atIdx + 1) || null;
            }
        } else if (rest.includes('==')) {
            const [n, v] = rest.split('==');
            name = n.trim();
            version = v?.trim() || null;
        } else {
            const atIdx = rest.lastIndexOf('@');
            if (atIdx > 0) {
                name = rest.slice(0, atIdx);
                version = rest.slice(atIdx + 1) || null;
            }
        }
        return normalizePackageSpec({ ecosystem, name, version });
    }

    if (!raw || typeof raw !== 'object') {
        throw new Error('Each package entry must be a string or object with { ecosystem, name }.');
    }

    const ecoRaw = String(raw.ecosystem || 'npm').trim().toLowerCase();
    const ecosystem = ecoRaw === 'pypi' ? 'pypi' : (ecoRaw === 'npm' ? 'npm' : null);
    if (!ecosystem) {
        throw new Error(`Unsupported package ecosystem "${raw.ecosystem}". Supported: npm, pypi.`);
    }

    const name = String(raw.name || '').trim();
    if (!name || name.length > 214 || !/^[@a-zA-Z0-9._/-]+$/.test(name) || name.includes('..')) {
        throw new Error(`Invalid package name "${raw.name}"`);
    }

    const version = raw.version ? String(raw.version).trim() : null;
    if (version && !/^[a-zA-Z0-9._+-]{1,64}$/.test(version)) {
        throw new Error(`Invalid package version "${raw.version}"`);
    }

    return {
        ecosystem,
        osvEcosystem: ecosystem === 'pypi' ? 'PyPI' : 'npm',
        name,
        version,
    };
}

export function classifyOsvSeverity(vuln) {
    const dbSev = String(vuln?.database_specific?.severity || '').toUpperCase();
    if (dbSev === 'CRITICAL') return 'CRITICAL';
    if (dbSev === 'HIGH') return 'HIGH';
    if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'MEDIUM';
    if (dbSev === 'LOW') return 'LOW';

    const sevEntries = Array.isArray(vuln?.severity) ? vuln.severity : [];
    for (const s of sevEntries) {
        const scoreStr = String(s?.score || '');
        const numeric = Number(scoreStr);
        if (Number.isFinite(numeric)) {
            if (numeric >= 9.0) return 'CRITICAL';
            if (numeric >= 7.0) return 'HIGH';
            if (numeric >= 4.0) return 'MEDIUM';
            return 'LOW';
        }
    }
    return 'UNKNOWN';
}

export function normalizeOsvVulns(rawVulns = [], maxVulns = 15) {
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
    const normalized = rawVulns.map((v) => {
        const severity = classifyOsvSeverity(v);
        const aliases = Array.isArray(v.aliases) ? v.aliases : [];
        const cveIds = aliases.filter((a) => /^CVE-/i.test(a));
        const fixedVersions = new Set();
        for (const aff of (v.affected || [])) {
            for (const r of (aff.ranges || [])) {
                for (const ev of (r.events || [])) {
                    if (ev.fixed) fixedVersions.add(String(ev.fixed));
                }
            }
        }
        const refUrl = (v.references || []).find((r) => r.type === 'ADVISORY')?.url
            || (v.references || [])[0]?.url
            || `https://osv.dev/vulnerability/${encodeURIComponent(v.id || '')}`;

        return {
            id: v.id || 'UNKNOWN',
            cveIds,
            aliases: aliases.slice(0, 5),
            severity,
            summary: sanitizeText(v.summary || v.details || 'No summary provided', 220),
            published: v.published || null,
            modified: v.modified || null,
            fixedVersions: [...fixedVersions].slice(0, 5),
            referenceUrl: refUrl,
        };
    });

    normalized.sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    for (const v of normalized) {
        counts[v.severity] = (counts[v.severity] || 0) + 1;
    }

    return {
        total: normalized.length,
        counts,
        items: normalized.slice(0, maxVulns),
    };
}

function computeVersionCadence(timestampsMs = [], nowMs = Date.now()) {
    const valid = timestampsMs.filter((ms) => Number.isFinite(ms) && ms > 0).sort((a, b) => a - b);
    if (valid.length === 0) {
        return {
            totalReleases: 0,
            latestReleaseDate: null,
            daysSinceLastRelease: null,
            releasesLast365Days: 0,
        };
    }
    const latestMs = valid[valid.length - 1];
    const daysSinceLastRelease = Math.max(0, Math.round((nowMs - latestMs) / 86_400_000));
    const cutoff365 = nowMs - 365 * 86_400_000;
    const releasesLast365Days = valid.filter((ms) => ms >= cutoff365).length;

    return {
        totalReleases: valid.length,
        latestReleaseDate: new Date(latestMs).toISOString(),
        daysSinceLastRelease,
        releasesLast365Days,
    };
}

function extractNpmLicense(rawLicense) {
    if (!rawLicense) return null;
    if (typeof rawLicense === 'string') return rawLicense.trim() || null;
    if (typeof rawLicense === 'object' && rawLicense.type) return String(rawLicense.type).trim();
    return null;
}

async function fetchNpmMetadata(spec, { fetchImpl, nowMs }) {
    const encoded = spec.name.startsWith('@')
        ? `@${encodeURIComponent(spec.name.slice(1))}`
        : encodeURIComponent(spec.name);

    // Fetch latest/target version metadata (small & fast) + abbreviated packument for version cadence
    const versionPath = spec.version ? encodeURIComponent(spec.version) : 'latest';
    const [verRes, packRes] = await Promise.all([
        fetchJsonSafe(`https://registry.npmjs.org/${encoded}/${versionPath}`, {}, { fetchImpl, timeoutMs: 8000 }),
        fetchJsonSafe(`https://registry.npmjs.org/${encoded}`, {
            headers: { Accept: 'application/vnd.npm.install-v1+json' },
        }, { fetchImpl, timeoutMs: 8000 }),
    ]);

    if (!verRes.ok && !packRes.ok) {
        return {
            found: false,
            error: verRes.error || packRes.error || 'Package not found on npm',
        };
    }

    const pack = packRes.ok ? packRes.data : null;
    const latestTagVersion = pack?.['dist-tags']?.latest || verRes.data?.version || null;
    const targetVersion = spec.version || latestTagVersion;
    const verData = verRes.ok ? verRes.data : (pack?.versions?.[targetVersion] || {});

    const timeMap = pack?.time || {};
    const timestamps = Object.entries(timeMap)
        .filter(([k]) => k !== 'created' && k !== 'modified')
        .map(([, v]) => Date.parse(v));

    if (timestamps.length === 0 && pack?.modified) {
        const modMs = Date.parse(pack.modified);
        if (Number.isFinite(modMs)) timestamps.push(modMs);
    }

    const totalVersionsCount = pack?.versions ? Object.keys(pack.versions).length : timestamps.length;
    const cadence = computeVersionCadence(timestamps, nowMs);
    if (totalVersionsCount > cadence.totalReleases) {
        cadence.totalReleases = totalVersionsCount;
    }

    const deprecatedReason = typeof verData?.deprecated === 'string' && verData.deprecated.trim()
        ? verData.deprecated.trim()
        : (verData?.deprecated === true ? 'Marked deprecated in npm registry' : null);

    const maintainers = Array.isArray(verData?.maintainers)
        ? verData.maintainers.length
        : (Array.isArray(pack?.maintainers) ? pack.maintainers.length : null);

    const directDepsCount = verData?.dependencies && typeof verData.dependencies === 'object'
        ? Object.keys(verData.dependencies).length
        : 0;

    return {
        found: true,
        registry: 'npmjs',
        targetVersion,
        latestVersion: latestTagVersion,
        description: sanitizeText(verData?.description || pack?.description || '', 240),
        license: extractNpmLicense(verData?.license || pack?.license),
        deprecated: Boolean(deprecatedReason),
        deprecatedReason,
        maintainersCount: maintainers,
        directDependenciesCount: directDepsCount,
        repositoryUrl: typeof verData?.repository === 'string'
            ? verData.repository
            : (verData?.repository?.url || null),
        homepage: verData?.homepage || null,
        cadence,
    };
}

async function fetchPypiMetadata(spec, { fetchImpl, nowMs }) {
    const encoded = encodeURIComponent(spec.name);
    const url = spec.version
        ? `https://pypi.org/pypi/${encoded}/${encodeURIComponent(spec.version)}/json`
        : `https://pypi.org/pypi/${encoded}/json`;

    const res = await fetchJsonSafe(url, {}, { fetchImpl, timeoutMs: 8500 });
    if (!res.ok || !res.data?.info) {
        return {
            found: false,
            error: res.error || 'Package not found on PyPI',
        };
    }

    const info = res.data.info;
    const releases = res.data.releases || {};
    const timestamps = [];
    for (const files of Object.values(releases)) {
        if (Array.isArray(files) && files.length > 0) {
            const firstTs = Date.parse(files[0].upload_time_iso_8601 || files[0].upload_time || '');
            if (Number.isFinite(firstTs)) timestamps.push(firstTs);
        }
    }
    const cadence = computeVersionCadence(timestamps, nowMs);
    const releaseCount = Object.keys(releases).length;
    if (releaseCount > cadence.totalReleases) cadence.totalReleases = releaseCount;

    let license = info.license_expression || info.license || null;
    if (license && license.length > 80) {
        license = sanitizeText(license, 80);
    }
    if (!license && Array.isArray(info.classifiers)) {
        const licCls = info.classifiers.find((c) => c.startsWith('License ::'));
        if (licCls) license = licCls.split('::').pop().trim();
    }

    const targetFiles = spec.version ? (res.data.urls || []) : (releases[info.version] || res.data.urls || []);
    const yankedEntry = Array.isArray(targetFiles) ? targetFiles.find((f) => f.yanked) : null;
    const deprecatedClassifier = Array.isArray(info.classifiers)
        && info.classifiers.some((c) => /Development Status :: 7 - Inactive/i.test(c));

    return {
        found: true,
        registry: 'pypi',
        targetVersion: spec.version || info.version || null,
        latestVersion: info.version || null,
        description: sanitizeText(info.summary || '', 240),
        license: license || null,
        deprecated: Boolean(yankedEntry || deprecatedClassifier),
        deprecatedReason: yankedEntry
            ? (yankedEntry.yanked_reason || 'Release yanked on PyPI')
            : (deprecatedClassifier ? 'Development Status :: 7 - Inactive' : null),
        maintainersCount: info.maintainer || info.author ? 1 : null,
        directDependenciesCount: Array.isArray(info.requires_dist) ? info.requires_dist.length : 0,
        repositoryUrl: info.project_urls?.Source || info.project_urls?.Repository || info.home_page || null,
        homepage: info.home_page || info.project_url || null,
        cadence,
    };
}

export function computeSupplyChainRisk({ meta, vulns }) {
    let score = 0;
    const findings = [];

    if (!meta.found) {
        return {
            riskScore: 80,
            riskLevel: 'HIGH',
            findings: [{ severity: 'HIGH', category: 'REGISTRY', message: meta.error || 'Package metadata unavailable.' }],
        };
    }

    // Vulnerability scoring
    if (vulns.counts.CRITICAL > 0) {
        score += Math.min(55, 35 + (vulns.counts.CRITICAL - 1) * 10);
        findings.push({ severity: 'CRITICAL', category: 'CVE', message: `${vulns.counts.CRITICAL} CRITICAL vulnerability advisory(ies) reported by OSV.dev.` });
    }
    if (vulns.counts.HIGH > 0) {
        score += Math.min(35, 22 + (vulns.counts.HIGH - 1) * 6);
        findings.push({ severity: 'HIGH', category: 'CVE', message: `${vulns.counts.HIGH} HIGH severity vulnerability advisory(ies) reported by OSV.dev.` });
    }
    if (vulns.counts.MEDIUM > 0) {
        score += Math.min(18, 8 + (vulns.counts.MEDIUM - 1) * 3);
        findings.push({ severity: 'MEDIUM', category: 'CVE', message: `${vulns.counts.MEDIUM} MEDIUM severity advisory(ies) found.` });
    }
    if (vulns.counts.LOW > 0 || vulns.counts.UNKNOWN > 0) {
        score += 4;
        findings.push({ severity: 'LOW', category: 'CVE', message: `${vulns.counts.LOW + vulns.counts.UNKNOWN} LOW/UNRATED advisory(ies) found.` });
    }

    // Deprecation / yanked
    if (meta.deprecated) {
        score += 25;
        findings.push({ severity: 'HIGH', category: 'LIFECYCLE', message: `Package/version is deprecated or yanked: ${meta.deprecatedReason || 'deprecated'}` });
    }

    // License check
    if (!meta.license || /^unknown$/i.test(meta.license)) {
        score += 10;
        findings.push({ severity: 'MEDIUM', category: 'LICENSE', message: 'No explicit open-source license declared in registry metadata.' });
    } else if (/AGPL|GPL-?3|GPL-?2/i.test(meta.license)) {
        score += 6;
        findings.push({ severity: 'INFO', category: 'LICENSE', message: `Strong copyleft license detected (${meta.license}); review commercial distribution compliance.` });
    }

    // Maintenance cadence
    if (meta.cadence?.daysSinceLastRelease !== null && meta.cadence.daysSinceLastRelease > 730) {
        score += 12;
        findings.push({ severity: 'MEDIUM', category: 'MAINTENANCE', message: `Stale release cadence: last release was ${meta.cadence.daysSinceLastRelease} days ago (>2 years).` });
    }

    // Outdated pinned version
    if (meta.targetVersion && meta.latestVersion && meta.targetVersion !== meta.latestVersion) {
        score += 5;
        findings.push({ severity: 'INFO', category: 'VERSION', message: `Audited version ${meta.targetVersion} trails latest release ${meta.latestVersion}.` });
    }

    const riskScore = Math.min(100, Math.max(0, Math.round(score)));
    let riskLevel = 'LOW';
    if (riskScore >= 70) riskLevel = 'CRITICAL';
    else if (riskScore >= 45) riskLevel = 'HIGH';
    else if (riskScore >= 20) riskLevel = 'MEDIUM';

    return { riskScore, riskLevel, findings };
}

async function auditSinglePackage(spec, { includeVulnerabilities, maxVulnsPerPackage, fetchImpl, nowMs }) {
    const metaPromise = spec.ecosystem === 'pypi'
        ? fetchPypiMetadata(spec, { fetchImpl, nowMs })
        : fetchNpmMetadata(spec, { fetchImpl, nowMs });

    const meta = await metaPromise;

    let vulns = {
        checked: false,
        source: 'skipped',
        total: 0,
        counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        items: [],
    };

    if (includeVulnerabilities) {
        const osvBody = {
            package: {
                name: spec.name,
                ecosystem: spec.osvEcosystem,
            },
        };
        const versionForOsv = spec.version || meta.targetVersion || null;
        if (versionForOsv) {
            osvBody.version = versionForOsv;
        }

        const osvRes = await fetchJsonSafe('https://api.osv.dev/v1/query', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(osvBody),
        }, { fetchImpl, timeoutMs: 8500 });

        if (osvRes.ok && osvRes.data) {
            const parsed = normalizeOsvVulns(osvRes.data.vulns || [], maxVulnsPerPackage);
            vulns = {
                checked: true,
                source: 'osv.dev',
                queriedVersion: versionForOsv,
                ...parsed,
            };
        } else {
            vulns = {
                checked: false,
                source: 'osv.dev',
                error: osvRes.error || 'OSV.dev unavailable',
                total: 0,
                counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
                items: [],
            };
        }
    }

    const { riskScore, riskLevel, findings } = computeSupplyChainRisk({ meta, vulns });

    return {
        ecosystem: spec.ecosystem,
        name: spec.name,
        requestedVersion: spec.version,
        auditedVersion: meta.targetVersion || spec.version || null,
        latestVersion: meta.latestVersion || null,
        found: meta.found,
        license: meta.license || null,
        deprecated: Boolean(meta.deprecated),
        deprecatedReason: meta.deprecatedReason || null,
        maintainersCount: meta.maintainersCount ?? null,
        directDependenciesCount: meta.directDependenciesCount ?? 0,
        description: meta.description || null,
        repositoryUrl: meta.repositoryUrl || null,
        cadence: meta.cadence || null,
        vulnerabilities: vulns,
        riskScore,
        riskLevel,
        findings,
    };
}

function buildMarkdownBrief(result) {
    const lines = [
        '# Open-Source Package Supply-Chain & CVE Risk Audit',
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Packages Audited**: ${result.summary.packagesAudited}/${result.summary.packagesRequested}`,
        `- **Total Live CVEs/Advisories (OSV.dev)**: ${result.summary.totalVulnerabilities} (${result.summary.criticalOrHighVulns} Critical/High)`,
        `- **Deprecated/Yanked**: ${result.summary.deprecatedCount}`,
        `- **Average Supply-Chain Risk Score**: ${result.summary.avgRiskScore}/100`,
        '',
        '## Package Matrix',
        '',
        '| Package | Version | Latest | License | CVEs | Deprecated | Risk |',
        '| --- | --- | --- | --- | --- | --- | --- |',
    ];

    for (const p of result.packages) {
        lines.push(
            `| \`${p.ecosystem}:${p.name}\` | ${p.auditedVersion || 'n/a'} | ${p.latestVersion || 'n/a'} | ${p.license || 'Unknown'} | ${p.vulnerabilities.total} (${p.vulnerabilities.counts.CRITICAL}C/${p.vulnerabilities.counts.HIGH}H) | ${p.deprecated ? 'YES' : 'No'} | **${p.riskLevel}** (${p.riskScore}) |`
        );
    }

    for (const p of result.packages) {
        lines.push('', `### ${p.ecosystem}:${p.name}@${p.auditedVersion || 'latest'} (${p.riskLevel}, Score ${p.riskScore}/100)`);
        if (p.cadence?.latestReleaseDate) {
            lines.push(`- **Release Cadence**: ${p.cadence.totalReleases} releases total, ${p.cadence.releasesLast365Days} in last 365d (last: ${p.cadence.latestReleaseDate.slice(0, 10)})`);
        }
        if (p.vulnerabilities.items.length > 0) {
            lines.push('- **Top Advisories**:');
            for (const v of p.vulnerabilities.items.slice(0, 5)) {
                const cveTag = v.cveIds.length > 0 ? ` (${v.cveIds[0]})` : '';
                const fixTag = v.fixedVersions.length > 0 ? ` | fix: ${v.fixedVersions[0]}` : '';
                lines.push(`  - **[${v.severity}] ${v.id}${cveTag}**: ${v.summary}${fixTag}`);
            }
        }
        if (p.findings.length === 0) {
            lines.push('- **Assessment**: Clean supply-chain posture with zero open OSV advisories.');
        } else {
            for (const f of p.findings) {
                lines.push(`- **[${f.severity}] ${f.category}**: ${f.message}`);
            }
        }
    }

    return lines.join('\n');
}

export async function runPkgSupplyChain(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    let rawSpecs = [];
    if (Array.isArray(rawInput.packages) && rawInput.packages.length > 0) {
        rawSpecs = rawInput.packages.slice(0, 10);
    } else if (rawInput.name) {
        rawSpecs = [{ ecosystem: rawInput.ecosystem || 'npm', name: rawInput.name, version: rawInput.version }];
    }

    if (rawSpecs.length === 0) {
        throw new Error('Input requires "packages" (non-empty array) or "name" (+ optional "ecosystem", "version").');
    }

    const specs = rawSpecs.map(normalizePackageSpec);
    const includeVulnerabilities = rawInput.includeVulnerabilities !== false;
    const maxVulnsPerPackage = clampInt(rawInput.maxVulnsPerPackage, 1, 50, 15);
    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');
    const nowMs = typeof nowImpl === 'function' ? nowImpl() : Date.now();

    const packages = await Promise.all(
        specs.map((spec) => auditSinglePackage(spec, { includeVulnerabilities, maxVulnsPerPackage, fetchImpl, nowMs }))
    );

    const totalVulnerabilities = packages.reduce((sum, p) => sum + p.vulnerabilities.total, 0);
    const criticalOrHighVulns = packages.reduce(
        (sum, p) => sum + p.vulnerabilities.counts.CRITICAL + p.vulnerabilities.counts.HIGH,
        0
    );
    const deprecatedCount = packages.filter((p) => p.deprecated).length;
    const avgRiskScore = packages.length > 0
        ? Number((packages.reduce((sum, p) => sum + p.riskScore, 0) / packages.length).toFixed(1))
        : 0;

    const summary = {
        packagesRequested: specs.length,
        packagesAudited: packages.length,
        totalVulnerabilities,
        criticalOrHighVulns,
        deprecatedCount,
        avgRiskScore,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        packages,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
