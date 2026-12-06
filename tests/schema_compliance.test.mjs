import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(__dirname, '..');
const ACTORS_DIR = join(ROOT_DIR, 'actors');
const CANONICAL_RUNTIME = readFileSync(
    join(ROOT_DIR, 'packages', 'actor-runtime', 'runtime.js'),
    'utf8'
);

const EXPECTED_MCP_ACTORS = [
    'sec-edgar-filings-mcp',
    'ssl-ct-subdomain-recon-mcp',
    'github-bounty-oss-intel-mcp',
];

const EXPECTED_STORE_ACTORS = [
    'ats-jobs-scraper',
    'b2b-contact-enricher',
    'pdf-to-markdown-tables',
    'shopify-store-intel',
    'youtube-transcript-batch',
];

function readJson(filePath) {
    return JSON.parse(readFileSync(filePath, 'utf8'));
}

test('factory contains all 8 expected actors (3 MCP vertical + 5 Apify Store actors)', () => {
    const dirs = readdirSync(ACTORS_DIR, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort();
    assert.deepEqual(dirs, [...EXPECTED_MCP_ACTORS, ...EXPECTED_STORE_ACTORS].sort());
});

for (const actorName of EXPECTED_MCP_ACTORS) {
    test(`[${actorName}] conforms to Apify Store v1 + PPE + MCP factory standard`, () => {
        const dir = join(ACTORS_DIR, actorName);
        const requiredFiles = [
            '.actor/actor.json',
            '.actor/input_schema.json',
            '.actor/pay_per_event.json',
            'Dockerfile',
            'package.json',
            'mcp_tool_schema.json',
            'README.md',
            'src/main.js',
            'src/core.js',
            'src/runtime.js',
        ];

        for (const rel of requiredFiles) {
            assert.equal(
                existsSync(join(dir, rel)),
                true,
                `Missing required file ${rel} in ${actorName}`
            );
        }

        // Runtime parity check
        const actorRuntime = readFileSync(join(dir, 'src/runtime.js'), 'utf8');
        assert.equal(actorRuntime, CANONICAL_RUNTIME, `${actorName}/src/runtime.js out of sync`);

        // .actor/actor.json checks
        const actorJson = readJson(join(dir, '.actor/actor.json'));
        assert.equal(actorJson.actorSpecification, 1);
        assert.equal(actorJson.name, actorName);
        assert.ok(actorJson.title && actorJson.title.length >= 10);
        assert.ok(actorJson.description && actorJson.description.length >= 40);
        assert.equal(actorJson.input, './input_schema.json');
        assert.equal(actorJson.dockerfile, '../Dockerfile');
        assert.ok(actorJson.storages?.dataset?.views?.overview);

        // .actor/input_schema.json checks
        const inputSchema = readJson(join(dir, '.actor/input_schema.json'));
        assert.equal(inputSchema.schemaVersion, 1);
        assert.equal(inputSchema.type, 'object');
        assert.ok(Array.isArray(inputSchema.required) && inputSchema.required.length >= 1);
        assert.ok(inputSchema.properties && Object.keys(inputSchema.properties).length >= 4);
        for (const reqField of inputSchema.required) {
            assert.ok(
                inputSchema.properties[reqField],
                `Required field ${reqField} missing in properties`
            );
        }
        for (const [propName, propDef] of Object.entries(inputSchema.properties)) {
            assert.ok(propDef.title, `Property ${propName} missing title`);
            assert.ok(propDef.type, `Property ${propName} missing type`);
            assert.ok(propDef.description, `Property ${propName} missing description`);
            assert.ok(propDef.editor, `Property ${propName} missing editor`);
        }

        // .actor/pay_per_event.json checks
        const ppe = readJson(join(dir, '.actor/pay_per_event.json'));
        assert.equal(ppe.pricingModel, 'PAY_PER_EVENT');
        assert.equal(ppe.currency, 'USD');
        assert.ok(ppe.events['actor-start'], 'Missing actor-start PPE event');
        assert.ok(ppe.events['mcp-bundle-generated'], 'Missing mcp-bundle-generated PPE event');
        assert.ok(Object.keys(ppe.events).length >= 3);
        for (const [evName, evDef] of Object.entries(ppe.events)) {
            assert.ok(evDef.eventTitle, `${evName} missing eventTitle`);
            assert.ok(evDef.eventDescription, `${evName} missing eventDescription`);
            assert.equal(typeof evDef.eventPriceUsd, 'number');
            assert.ok(evDef.eventPriceUsd > 0 && evDef.eventPriceUsd < 5);
        }

        // mcp_tool_schema.json checks
        const mcpSchema = readJson(join(dir, 'mcp_tool_schema.json'));
        assert.ok(/^[a-z0-9_]+$/.test(mcpSchema.name), 'MCP tool name must be snake_case');
        assert.ok(mcpSchema.description && mcpSchema.description.length >= 30);
        assert.equal(mcpSchema.apifyActor?.actorName, actorName);
        assert.equal(mcpSchema.apifyActor?.pricingModel, 'PAY_PER_EVENT');
        assert.equal(mcpSchema.annotations?.readOnlyHint, true);
        assert.equal(mcpSchema.inputSchema?.type, 'object');
        assert.equal(mcpSchema.outputSchema?.type, 'object');

        // package.json checks
        const pkg = readJson(join(dir, 'package.json'));
        assert.equal(pkg.name, actorName);
        assert.equal(pkg.type, 'module');
        assert.ok(pkg.dependencies?.apify, 'package.json must declare apify SDK dependency');

        // Dockerfile checks
        const dockerfile = readFileSync(join(dir, 'Dockerfile'), 'utf8');
        assert.match(dockerfile, /FROM\s+(node:20|apify\/actor-node:20)/);
        assert.match(dockerfile, /USER\s+node/);
        assert.match(dockerfile, /CMD\s+\["node",\s*"src\/main\.js"\]/);

        // README checks
        const readme = readFileSync(join(dir, 'README.md'), 'utf8');
        assert.ok(readme.length > 500, 'README.md should be detailed Apify Store copy');
        assert.match(readme, /Pay-Per-Event/i);
        assert.match(readme, /mcp\.apify\.com/i);
    });
}

for (const actorName of EXPECTED_STORE_ACTORS) {
    test(`[${actorName}] conforms to Apify Store v1 + PPE standalone actor standard`, () => {
        const dir = join(ACTORS_DIR, actorName);
        const requiredFiles = [
            '.actor/actor.json',
            '.actor/input_schema.json',
            '.actor/output_schema.json',
            '.actor/pay_per_event.json',
            'Dockerfile',
            'package.json',
            'README.md',
            'src/main.js',
        ];

        for (const rel of requiredFiles) {
            assert.equal(
                existsSync(join(dir, rel)),
                true,
                `Missing required file ${rel} in ${actorName}`
            );
        }

        const actorJson = readJson(join(dir, '.actor/actor.json'));
        assert.equal(actorJson.actorSpecification, 1);
        assert.equal(actorJson.name, actorName);
        assert.ok(actorJson.title && actorJson.title.length >= 10);
        assert.ok(actorJson.description && actorJson.description.length >= 30);
        assert.equal(actorJson.input, './input_schema.json');
        assert.equal(actorJson.output, './output_schema.json');
        assert.equal(actorJson.dockerfile, '../Dockerfile');
        assert.equal(actorJson.storages?.dataset?.actorSpecification, 1);
        assert.ok(actorJson.storages?.dataset?.views?.overview);

        const outputSchema = readJson(join(dir, '.actor/output_schema.json'));
        assert.equal(outputSchema.actorOutputSchemaVersion, 1);
        assert.equal(outputSchema.type, 'object');
        assert.ok(outputSchema.title && outputSchema.title.length >= 10);
        assert.ok(outputSchema.description && outputSchema.description.length >= 20);
        assert.equal(outputSchema.properties?.results?.type, 'string');
        assert.equal(outputSchema.properties?.results?.template, '{{links.apiDefaultDatasetUrl}}/items');
        assert.equal(outputSchema.properties?.overview?.type, 'string');
        assert.equal(outputSchema.properties?.overview?.template, '{{links.apiDefaultDatasetUrl}}/items?view=overview');

        const inputSchema = readJson(join(dir, '.actor/input_schema.json'));
        assert.equal(inputSchema.schemaVersion, 1);
        assert.equal(inputSchema.type, 'object');
        assert.ok(inputSchema.properties && Object.keys(inputSchema.properties).length >= 3);

        const ppe = readJson(join(dir, '.actor/pay_per_event.json'));
        assert.equal(ppe.pricingModel, 'PAY_PER_EVENT');
        assert.equal(ppe.currency, 'USD');
        assert.ok(Object.keys(ppe.events || {}).length >= 1);
        for (const [evName, evDef] of Object.entries(ppe.events)) {
            assert.ok(evDef.eventTitle, `${actorName}:${evName} missing eventTitle`);
            assert.equal(typeof evDef.eventPriceUsd, 'number');
            assert.ok(evDef.eventPriceUsd > 0 && evDef.eventPriceUsd < 5);
        }

        const pkg = readJson(join(dir, 'package.json'));
        assert.equal(pkg.name, actorName);
        assert.equal(pkg.type, 'module');
        assert.ok(pkg.dependencies?.apify, `${actorName}/package.json must declare apify SDK dependency`);

        const dockerfile = readFileSync(join(dir, 'Dockerfile'), 'utf8');
        assert.match(dockerfile, /FROM\s+(node:2[02]|apify\/actor-node:2[02])/);
        assert.match(dockerfile, /CMD\s+\["node",\s*"src\/main\.js"\]/);

        const readme = readFileSync(join(dir, 'README.md'), 'utf8');
        assert.ok(readme.length > 500, `${actorName}/README.md should be detailed Apify Store copy`);
        assert.match(readme, /Pay-Per-Event/i);
    });
}
