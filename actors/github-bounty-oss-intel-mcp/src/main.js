import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createActorRuntime } from './runtime.js';
import { runGithubOssIntel } from './core.js';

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
            repos: ['apify/crawlee'],
            mode: 'full',
            maxItemsPerRepo: 20,
            minReactions: 1,
            outputFormat: 'mcp_markdown',
        },
    });

    await actorRuntime.init();
    const rawInput = await actorRuntime.getInput();

    await actorRuntime.charge({ eventName: 'actor-start', count: 1 });

    const result = await runGithubOssIntel(rawInput, {
        fetchImpl,
        sleepImpl,
        nowImpl,
        onRepoAnalyzed: async (repoProfile) => {
            await actorRuntime.pushData(repoProfile);
            await actorRuntime.charge({ eventName: 'repo-analyzed', count: 1 });
        },
        onIntelItemExtracted: async (item) => {
            await actorRuntime.pushData(item);
            await actorRuntime.charge({ eventName: 'intel-item-extracted', count: 1 });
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
        `Analyzed ${result.summary.reposProcessed} repos: ${result.summary.bountiesFound} bounties ($${result.summary.totalBountyValueUsd}), ${result.summary.painPointsFound} pain points, ${result.summary.releasesFound} releases.`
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
                rateLimit: result.rateLimit,
                totalChargedUsd: billing.totalChargedUsd,
                runtimeMode: billing.runtimeMode,
            }, null, 2));
        })
        .catch((err) => {
            console.error('[github-bounty-oss-intel-mcp] Fatal error:', err.message);
            process.exitCode = 1;
        });
}
