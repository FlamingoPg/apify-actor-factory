import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

/**
 * Factory-standard Apify Actor runtime adapter.
 *
 * - On Apify Cloud (`APIFY_IS_AT_HOME=1` or `APIFY_USE_SDK=1`) with the `apify` package installed,
 *   it delegates `init`, `getInput`, `pushData`, `setValue`, `charge`, and `exit` to the official Apify SDK v3.
 * - Locally without an Apify token or `node_modules`, it runs in zero-config standalone mode,
 *   persisting Apify-compatible dataset & key-value store artifacts plus an exact Pay-Per-Event (PPE) ledger.
 */

export function loadJsonFile(filePath) {
    return JSON.parse(readFileSync(filePath, 'utf8'));
}

export function loadPpeConfig(actorDir) {
    const ppePath = join(actorDir, '.actor', 'pay_per_event.json');
    if (!existsSync(ppePath)) {
        throw new Error(`Missing PPE pricing configuration at ${ppePath}`);
    }
    const raw = loadJsonFile(ppePath);
    const events = {};
    for (const [eventName, def] of Object.entries(raw.events || {})) {
        events[eventName] = {
            eventTitle: def.eventTitle || eventName,
            eventDescription: def.eventDescription || '',
            eventPriceUsd: Number(def.eventPriceUsd || 0),
        };
    }
    return {
        currency: raw.currency || 'USD',
        pricingModel: raw.pricingModel || 'PAY_PER_EVENT',
        events,
    };
}

function parseCliInput(argv = process.argv.slice(2)) {
    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--input-json' && argv[i + 1]) {
            return JSON.parse(argv[i + 1]);
        }
        if (arg === '--input' && argv[i + 1]) {
            return loadJsonFile(resolve(argv[i + 1]));
        }
    }
    return null;
}

export function createActorRuntime({
    actorDir,
    storageDir = null,
    inputOverride = null,
    defaultInput = {},
    inMemoryOnly = false,
    forceStandalone = false,
    maxTotalChargeUsd = null,
} = {}) {
    if (!actorDir) {
        throw new Error('createActorRuntime requires actorDir');
    }

    const resolvedActorDir = resolve(actorDir);
    const resolvedStorageDir = storageDir
        ? resolve(storageDir)
        : resolve(process.env.APIFY_LOCAL_STORAGE_DIR || join(resolvedActorDir, 'storage'));
    const ppeConfig = loadPpeConfig(resolvedActorDir);

    const envBudget = process.env.ACTOR_MAX_TOTAL_CHARGE_USD
        ? Number(process.env.ACTOR_MAX_TOTAL_CHARGE_USD)
        : null;
    const budgetCapUsd = Number.isFinite(maxTotalChargeUsd) && maxTotalChargeUsd !== null
        ? maxTotalChargeUsd
        : (Number.isFinite(envBudget) ? envBudget : null);

    let sdkActor = null;
    let mode = 'standalone';
    let initialized = false;
    let exited = false;
    let datasetCounter = 0;

    const pushedData = [];
    const kvStore = new Map();
    const chargeEvents = [];
    const chargeTotalsByEvent = {};
    let totalChargedUsd = 0;

    function ensureDir(dirPath) {
        if (!inMemoryOnly && !existsSync(dirPath)) {
            mkdirSync(dirPath, { recursive: true });
        }
    }

    async function init() {
        if (initialized) return;
        const shouldTrySdk = !forceStandalone && (
            process.env.APIFY_IS_AT_HOME === '1'
            || process.env.APIFY_USE_SDK === '1'
        );

        if (shouldTrySdk) {
            try {
                const mod = await import('apify');
                sdkActor = mod.Actor || mod.default?.Actor || null;
                if (sdkActor && typeof sdkActor.init === 'function') {
                    await sdkActor.init();
                    mode = 'apify-sdk';
                    initialized = true;
                    return;
                }
            } catch (err) {
                if (process.env.APIFY_IS_AT_HOME === '1') {
                    throw new Error(`Failed to initialize Apify SDK at home: ${err.message}`);
                }
            }
        }

        mode = 'standalone';
        if (!inMemoryOnly) {
            ensureDir(join(resolvedStorageDir, 'datasets', 'default'));
            ensureDir(join(resolvedStorageDir, 'key_value_stores', 'default'));
        }
        initialized = true;
    }

    async function getInput() {
        if (!initialized) await init();

        if (inputOverride !== null && inputOverride !== undefined) {
            return { ...defaultInput, ...inputOverride };
        }

        if (mode === 'apify-sdk' && sdkActor) {
            const sdkInput = await sdkActor.getInput();
            return { ...defaultInput, ...(sdkInput || {}) };
        }

        const cliInput = parseCliInput();
        if (cliInput) {
            return { ...defaultInput, ...cliInput };
        }

        if (process.env.APIFY_INPUT) {
            return { ...defaultInput, ...JSON.parse(process.env.APIFY_INPUT) };
        }

        const kvInputPath = join(resolvedStorageDir, 'key_value_stores', 'default', 'INPUT.json');
        if (existsSync(kvInputPath)) {
            return { ...defaultInput, ...loadJsonFile(kvInputPath) };
        }

        return { ...defaultInput };
    }

    async function pushData(data) {
        if (!initialized) await init();
        const items = Array.isArray(data) ? data : [data];
        if (items.length === 0) return;

        for (const item of items) {
            pushedData.push(item);
        }

        if (mode === 'apify-sdk' && sdkActor) {
            await sdkActor.pushData(items);
            return;
        }

        if (!inMemoryOnly) {
            const datasetDir = join(resolvedStorageDir, 'datasets', 'default');
            ensureDir(datasetDir);
            for (const item of items) {
                datasetCounter += 1;
                const fileName = `${String(datasetCounter).padStart(9, '0')}.json`;
                writeFileSync(join(datasetDir, fileName), JSON.stringify(item, null, 2), 'utf8');
            }
        }
    }

    async function setValue(key, value, options = {}) {
        if (!initialized) await init();
        kvStore.set(key, { value, contentType: options.contentType || null });

        if (mode === 'apify-sdk' && sdkActor) {
            await sdkActor.setValue(key, value, options);
            return;
        }

        if (!inMemoryOnly) {
            const kvDir = join(resolvedStorageDir, 'key_value_stores', 'default');
            ensureDir(kvDir);
            const isString = typeof value === 'string';
            const ext = key.includes('.') ? '' : (isString ? '.txt' : '.json');
            const outPath = join(kvDir, `${key}${ext}`);
            ensureDir(dirname(outPath));
            const payload = isString ? value : JSON.stringify(value, null, 2);
            writeFileSync(outPath, payload, 'utf8');
        }
    }

    async function charge({ eventName, count = 1 } = {}) {
        if (!initialized) await init();
        if (!eventName || typeof eventName !== 'string') {
            throw new Error('charge() requires a string eventName');
        }
        const eventDef = ppeConfig.events[eventName];
        if (!eventDef) {
            throw new Error(
                `Unknown PPE event "${eventName}". Declared events: ${Object.keys(ppeConfig.events).join(', ')}`
            );
        }

        const requestedCount = Math.max(0, Math.floor(Number(count) || 0));
        if (requestedCount === 0) {
            return {
                eventName,
                requestedCount: 0,
                chargedCount: 0,
                unitPriceUsd: eventDef.eventPriceUsd,
                chargedUsd: 0,
                eventChargeLimitReached: false,
            };
        }

        let allowedCount = requestedCount;
        let eventChargeLimitReached = false;

        if (budgetCapUsd !== null && eventDef.eventPriceUsd > 0) {
            const remainingBudget = Math.max(0, budgetCapUsd - totalChargedUsd);
            const maxAffordable = Math.floor((remainingBudget + 1e-9) / eventDef.eventPriceUsd);
            if (maxAffordable < requestedCount) {
                allowedCount = maxAffordable;
                eventChargeLimitReached = true;
            }
        }

        if (mode === 'apify-sdk' && sdkActor && typeof sdkActor.charge === 'function') {
            if (allowedCount > 0) {
                const sdkResult = await sdkActor.charge({ eventName, count: allowedCount });
                if (sdkResult && typeof sdkResult.eventChargeLimitReached === 'boolean') {
                    eventChargeLimitReached = eventChargeLimitReached || sdkResult.eventChargeLimitReached;
                }
            }
        }

        const chargedUsd = Number((allowedCount * eventDef.eventPriceUsd).toFixed(6));
        totalChargedUsd = Number((totalChargedUsd + chargedUsd).toFixed(6));

        if (!chargeTotalsByEvent[eventName]) {
            chargeTotalsByEvent[eventName] = {
                eventTitle: eventDef.eventTitle,
                unitPriceUsd: eventDef.eventPriceUsd,
                count: 0,
                totalUsd: 0,
            };
        }
        chargeTotalsByEvent[eventName].count += allowedCount;
        chargeTotalsByEvent[eventName].totalUsd = Number(
            (chargeTotalsByEvent[eventName].totalUsd + chargedUsd).toFixed(6)
        );

        chargeEvents.push({
            timestamp: new Date().toISOString(),
            eventName,
            requestedCount,
            chargedCount: allowedCount,
            unitPriceUsd: eventDef.eventPriceUsd,
            chargedUsd,
            eventChargeLimitReached,
        });

        return {
            eventName,
            requestedCount,
            chargedCount: allowedCount,
            unitPriceUsd: eventDef.eventPriceUsd,
            chargedUsd,
            eventChargeLimitReached,
        };
    }

    function getChargeSummary() {
        return {
            pricingModel: ppeConfig.pricingModel,
            currency: ppeConfig.currency,
            runtimeMode: mode,
            budgetCapUsd,
            totalChargedUsd: Number(totalChargedUsd.toFixed(6)),
            byEvent: structuredClone(chargeTotalsByEvent),
            events: structuredClone(chargeEvents),
        };
    }

    async function exit(statusMessage = null) {
        if (exited) return;
        const ledger = getChargeSummary();
        await setValue('PPE_LEDGER', ledger);

        if (mode === 'apify-sdk' && sdkActor) {
            exited = true;
            await sdkActor.exit(statusMessage || undefined);
            return;
        }
        exited = true;
    }

    return {
        init,
        getInput,
        pushData,
        setValue,
        charge,
        exit,
        getChargeSummary,
        getDatasetItems: () => structuredClone(pushedData),
        getKeyValueStore: () => new Map(kvStore),
        getMode: () => mode,
        getStorageDir: () => resolvedStorageDir,
    };
}
