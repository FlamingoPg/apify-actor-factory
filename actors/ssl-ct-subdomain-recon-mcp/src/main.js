import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createActorRuntime } from './runtime.js';
import { runSslCtRecon } from './core.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const ACTOR_DIR = resolve(__dirname, '..');

export async function executeActor({
    runtime = null,
    inputOverride = null,
    storageDir = null,
    inMemoryOnly = false,
    forceStandalone = false,
    fetchImpl = fetch,
    sleepImpl = undefined,
    nowImpl = undefined,
} = {}) {
    const actorRuntime = runtime || createActorRuntime({
        actorDir: ACTOR_DIR,
        inputOverride,
        storageDir,
        inMemoryOnly,
        forceStandalone,
        defaultInput: {
            domains: ['example.com'],
            includeExpired: false,
            expiryWarningDays: 30,
            includeRdap: true,
            maxSubdomains: 100,
            outputFormat: 'mcp_markdown',
        },
    });

    await actorRuntime.init();
    const rawInput = await actorRuntime.getInput();

    await actorRuntime.charge({ eventName: 'actor-start', count: 1 });

    const result = await runSslCtRecon(rawInput, {
        fetchImpl,
        sleepImpl,
        nowImpl,
        onDomainCompleted: async (domainSummary) => {
            await actorRuntime.pushData(domainSummary);
            await actorRuntime.charge({ eventName: 'domain-recon-completed', count: 1 });
        },
        onSubdomainDiscovered: async (subdomainRecord) => {
            await actorRuntime.pushData(subdomainRecord);
            await actorRuntime.charge({ eventName: 'subdomain-discovered', count: 1 });
        },
    });

    if (result.markdown) {
        await actorRuntime.setValue('MCP_BUNDLE.md', result.markdown, {
            contentType: 'text/markdown; charset=utf-8',
        });
        await actorRuntime.charge({ eventName: 'mcp-bundle-generated', count: 1 });
    }

    const chargeSummary = actorRuntime.getChargeSummary();
    const outputPayload = {
        ...result,
        billing: chargeSummary,
    };

    await actorRuntime.setValue('OUTPUT', outputPayload);
    await actorRuntime.exit(
        `Audited ${result.summary.domainsProcessed} domains, discovered ${result.summary.totalSubdomainsReturned} subdomains (${result.summary.totalExpiryAlerts} expiry alerts).`
    );

    return {
        result: outputPayload,
        billing: chargeSummary,
        datasetItems: actorRuntime.getDatasetItems(),
        runtimeMode: actorRuntime.getMode(),
    };
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirectRun) {
    executeActor()
        .then(({ result, billing }) => {
            console.log(JSON.stringify({
                actor: result.actor,
                summary: result.summary,
                totalChargedUsd: billing.totalChargedUsd,
                runtimeMode: billing.runtimeMode,
            }, null, 2));
        })
        .catch((err) => {
            console.error('[ssl-ct-subdomain-recon-mcp] Fatal error:', err.message);
            process.exitCode = 1;
        });
}
