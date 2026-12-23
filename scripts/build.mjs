import { mkdir, readFile, writeFile, copyFile } from 'node:fs/promises';
import { stripTypeScriptTypes } from 'node:module';
await mkdir('dist', { recursive: true });
const source = await readFile('src/index.ts', 'utf8');
await writeFile('dist/index.js', stripTypeScriptTypes(source, { mode: 'strip' }));
await copyFile('src/index.d.ts', 'dist/index.d.ts');
await copyFile('src/index.d.ts', 'dist/index.d.cts');
await writeFile('dist/index.cjs', "exports.createCipherField = async (...args) => (await import('./index.js')).createCipherField(...args);\n");
