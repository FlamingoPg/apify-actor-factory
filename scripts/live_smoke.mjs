#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { executeActor as runSecEdgar } from '../actors/sec-edgar-filings-mcp/src/main.js';
import { executeActor as runSslCt } from '../actors/ssl-ct-subdomain-recon-mcp/src/main.js';
import { executeActor as runGithubOss } from '../actors/github-bounty-oss-intel-mcp/src/main.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(__dirname, '..');
const SMOKE_STORAGE_ROOT = join(ROOT_DIR, 'storage', 'smoke_runs');

const shouldBuildDocker = process.argv.includes('--docker');

async function runSingleSmoke(name, fn, inputOverride) {
    const storageDir = join(SMOKE_STORAGE_ROOT, name);
    rmSync(storageDir, { recursive: true, force: true });
    mkdirSync(storageDir, { recursive: true });

    const startedAt = Date.now();
    console.log(`\n[LIVE SMOKE] Running ${name}...`);
    try {
        const { result, billing, datasetItems } = await fn({
            storageDir,
            inputOverride,
            forceStandalone: true,
        });
        const durationMs = Date.now() - startedAt;
        const report = {
            actor: name,
            status: result.errors?.length > 0 && datasetItems.length === 0 ? 'DEGRADED' : 'PASS',
            durationMs,
            datasetRecords: datasetItems.length,
            totalChargedUsd: billing.totalChargedUsd,
            summary: result.summary,
            errors: result.errors || [],
            rateLimit: result.rateLimit || null,
            ctSource: result.domains?.[0]?.ctSource || null,
            markdownLength: result.markdown ? result.markdown.length : 0,
            markdownPreview: result.markdown ? result.markdown.split('\n').slice(0, 18).join('\n') : null,
            storageDir,
        };
        console.log(
            `  -> ${report.status} in ${durationMs}ms | records=${datasetItems.length} | PPE=$${billing.totalChargedUsd.toFixed(4)} | errors=${report.errors.length}`
        );
        return report;
    } catch (err) {
        const durationMs = Date.now() - startedAt;
        console.error(`  -> FAIL in ${durationMs}ms: ${err.message}`);
        return {
            actor: name,
            status: 'FAIL',
            durationMs,
            error: err.message,
        };
    }
}

function runDockerBuilds(actorNames) {
    const results = [];
    for (const actorName of actorNames) {
        const actorDir = join(ROOT_DIR, 'actors', actorName);
        const tag = `apify-factory-${actorName}:smoke`;
        console.log(`\n[DOCKER BUILD] Building ${tag} from ${actorDir}...`);
        const startedAt = Date.now();
        const proc = spawnSync('docker', ['build', '-t', tag, actorDir], {
            cwd: ROOT_DIR,
            encoding: 'utf8',
        });
        const durationMs = Date.now() - startedAt;
        if (proc.status === 0) {
            const sizeProc = spawnSync('docker', ['images', tag, '--format', '{{.Size}}'], {
                encoding: 'utf8',
            });
            const imageSize = (sizeProc.stdout || '').trim() || 'unknown';
            console.log(`  -> PASS in ${durationMs}ms (size: ${imageSize})`);
            results.push({ actor: actorName, tag, status: 'PASS', durationMs, imageSize });
        } else {
            console.error(`  -> FAIL in ${durationMs}ms:\n${proc.stderr || proc.stdout}`);
            results.push({
                actor: actorName,
                tag,
                status: 'FAIL',
                durationMs,
                error: (proc.stderr || proc.stdout || '').slice(-800),
            });
        }
    }
    return results;
}

async function main() {
    mkdirSync(SMOKE_STORAGE_ROOT, { recursive: true });

    const smokeReports = [];

    smokeReports.push(await runSingleSmoke('sec-edgar-filings-mcp', runSecEdgar, {
        tickers: ['AAPL'],
        formTypes: ['10-K', '10-Q', '8-K', '4'],
        maxFilingsPerTicker: 5,
        includeFactsSummary: true,
        parseForm4Details: true,
        maxForm4ParsesPerTicker: 2,
        outputFormat: 'mcp_markdown',
    }));

    smokeReports.push(await runSingleSmoke('ssl-ct-subdomain-recon-mcp', runSslCt, {
        domains: ['iana.org'],
        includeExpired: false,
        expiryWarningDays: 30,
        includeRdap: true,
        maxSubdomains: 25,
        outputFormat: 'mcp_markdown',
        requestTimeoutMs: 25000,
    }));

    smokeReports.push(await runSingleSmoke('github-bounty-oss-intel-mcp', runGithubOss, {
        repos: ['apify/crawlee'],
        mode: 'full',
        maxItemsPerRepo: 5,
        minReactions: 1,
        outputFormat: 'mcp_markdown',
    }));

    let dockerReports = [];
    if (shouldBuildDocker) {
        dockerReports = runDockerBuilds([
            'sec-edgar-filings-mcp',
            'ssl-ct-subdomain-recon-mcp',
            'github-bounty-oss-intel-mcp',
        ]);
    }

    const fullReport = {
        executedAt: new Date().toISOString(),
        smokeReports,
        dockerReports,
    };

    const reportPath = join(SMOKE_STORAGE_ROOT, 'smoke_report.json');
    writeFileSync(reportPath, JSON.stringify(fullReport, null, 2), 'utf8');

    console.log('\n========================================');
    console.log('LIVE SMOKE SUMMARY');
    console.log('========================================');
    console.table(smokeReports.map((r) => ({
        actor: r.actor,
        status: r.status,
        durationMs: r.durationMs,
        records: r.datasetRecords ?? 0,
        ppeUsd: r.totalChargedUsd ?? 0,
        errors: r.errors?.length ?? (r.error ? 1 : 0),
    })));

    if (dockerReports.length > 0) {
        console.table(dockerReports.map((d) => ({
            actor: d.actor,
            status: d.status,
            durationMs: d.durationMs,
            imageSize: d.imageSize || 'N/A',
        })));
    }

    console.log(`Saved detailed smoke report to ${reportPath}`);

    const anyHardFail = smokeReports.some((r) => r.status === 'FAIL')
        || dockerReports.some((d) => d.status === 'FAIL');
    if (anyHardFail) {
        process.exitCode = 1;
    }
}

main();
