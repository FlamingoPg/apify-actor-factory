import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createActorRuntime } from './runtime.js';
import { runSecEdgarExtraction } from './core.js';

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
            tickers: ['AAPL', 'NVDA'],
            formTypes: ['10-K', '10-Q', '8-K', '4'],
            maxFilingsPerTicker: 10,
            includeFactsSummary: true,
            parseForm4Details: true,
            maxForm4ParsesPerTicker: 5,
            outputFormat: 'mcp_markdown',
        },
    });

    await actorRuntime.init();
    const rawInput = await actorRuntime.getInput();

    await actorRuntime.charge({ eventName: 'actor-start', count: 1 });

    const result = await runSecEdgarExtraction(rawInput, {
        fetchImpl,
        sleepImpl,
        nowImpl,
        onFilingExtracted: async (filingRecord) => {
            await actorRuntime.pushData(filingRecord);
            await actorRuntime.charge({ eventName: 'filing-extracted', count: 1 });
        },
        onXbrlExtracted: async (summaryRecord) => {
            await actorRuntime.pushData(summaryRecord);
            await actorRuntime.charge({ eventName: 'xbrl-facts-extracted', count: 1 });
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
        `Extracted ${result.summary.filingsExtracted} SEC filings and ${result.summary.xbrlSummariesExtracted} XBRL summaries.`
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
            console.error('[sec-edgar-filings-mcp] Fatal error:', err.message);
            process.exitCode = 1;
        });
}
