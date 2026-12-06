#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(__dirname, '..');
const ACTORS_DIR = join(ROOT_DIR, 'actors');

function banner(title) {
    console.log(`\n========================================\n${title}\n========================================`);
}

function inspectActors() {
    const actors = readdirSync(ACTORS_DIR, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort();

    const rows = [];
    for (const actorName of actors) {
        const dir = join(ACTORS_DIR, actorName);
        const actorJson = JSON.parse(readFileSync(join(dir, '.actor/actor.json'), 'utf8'));
        const inputSchema = JSON.parse(readFileSync(join(dir, '.actor/input_schema.json'), 'utf8'));
        const ppe = JSON.parse(readFileSync(join(dir, '.actor/pay_per_event.json'), 'utf8'));
        const mcpPath = join(dir, 'mcp_tool_schema.json');
        const mcp = existsSync(mcpPath) ? JSON.parse(readFileSync(mcpPath, 'utf8')) : null;

        const eventCount = Object.keys(ppe.events || {}).length;
        const propCount = Object.keys(inputSchema.properties || {}).length;
        const hasDockerfile = existsSync(join(dir, 'Dockerfile'));
        const hasReadme = existsSync(join(dir, 'README.md'));

        rows.push({
            actor: actorName,
            spec: `v${actorJson.actorSpecification}`,
            inputs: propCount,
            ppeEvents: eventCount,
            mcpTool: mcp ? mcp.name : '(apify-store)',
            dockerfile: hasDockerfile ? 'OK' : 'MISSING',
            readme: hasReadme ? 'OK' : 'MISSING',
        });
    }
    return rows;
}

function main() {
    banner('1. Apify Actor Factory Manifest Audit');
    const summaryRows = inspectActors();
    console.table(summaryRows);

    const missing = summaryRows.filter((r) => r.dockerfile !== 'OK' || r.readme !== 'OK');
    if (missing.length > 0) {
        console.error('Actor manifest audit failed for:', missing.map((m) => m.actor).join(', '));
        process.exit(1);
    }

    banner('2. x402 USDC Gateway Module Check');
    const x402Required = [
        'src/x402_gateway/cdp_auth.js',
        'src/x402_gateway/config.js',
        'src/x402_gateway/middleware.js',
        'src/x402_gateway/discovery.js',
        'src/x402_gateway/server.js',
        'src/x402_gateway/modules/http_utils.js',
        'src/x402_gateway/modules/dns_email_security.js',
        'src/x402_gateway/modules/pkg_supply_chain.js',
        'src/x402_gateway/modules/entity_compliance.js',
        'src/x402_gateway/modules/defi_protocol_risk.js',
        'src/x402_gateway/modules/arxiv_openalex_intel.js',
        'src/x402_gateway/modules/us_macro_treasury.js',
        'src/x402_gateway/modules/webpage_markdown.js',
        'Dockerfile.x402',
        'render.yaml',
        'fly.toml',
        'vercel.json',
        'api/index.js',
        'scripts/verify_live_x402.mjs',
    ];
    for (const rel of x402Required) {
        if (!existsSync(join(ROOT_DIR, rel))) {
            console.error(`Missing x402 gateway file: ${rel}`);
            process.exit(1);
        }
    }
    console.log(`x402 Gateway files verified (${x402Required.length}/${x402Required.length} OK).`);

    banner('3. Offline Deterministic Test Suite (node --test)');
    const testResult = spawnSync(
        process.execPath,
        [
            '--test',
            '--test-reporter=spec',
            'tests/schema_compliance.test.mjs',
            'tests/sec_edgar_actor.test.mjs',
            'tests/ssl_ct_recon_actor.test.mjs',
            'tests/github_bounty_actor.test.mjs',
            'tests/x402_gateway.test.mjs',
            'tests/x402_expanded_modules.test.mjs',
            'tests/cdp_auth_and_deploy.test.mjs',
            'tests/vercel_adapter.test.mjs',
        ],
        {
            cwd: ROOT_DIR,
            stdio: 'inherit',
        }
    );

    if (testResult.status !== 0) {
        console.error('\n[FAIL] Offline deterministic tests failed.');
        process.exit(testResult.status || 1);
    }

    banner('ALL VERIFICATION CHECKS PASSED');
    console.log(`Verified ${summaryRows.length} Apify Actors + Native x402 USDC Gateway (Spec v1 + PPE + MCP + x402 + Offline Tests).`);
}

main();
