#!/usr/bin/env node
import { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const canonicalRuntime = join(rootDir, 'packages', 'actor-runtime', 'runtime.js');
const actorsDir = join(rootDir, 'actors');

if (!existsSync(canonicalRuntime)) {
    throw new Error(`Canonical runtime missing: ${canonicalRuntime}`);
}

if (existsSync(actorsDir)) {
    const actors = readdirSync(actorsDir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name);

    for (const actorName of actors) {
        const destDir = join(actorsDir, actorName, 'src');
        mkdirSync(destDir, { recursive: true });
        const destFile = join(destDir, 'runtime.js');
        copyFileSync(canonicalRuntime, destFile);
        console.log(`Synced runtime.js -> actors/${actorName}/src/runtime.js`);
    }
}
