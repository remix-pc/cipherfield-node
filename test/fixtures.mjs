import { readFileSync } from 'node:fs';
import { Keyset } from '../dist/index.js';

export const vectors = Object.fromEntries(
  readFileSync(new URL('./fixtures/v0.9.properties', import.meta.url), 'utf8')
    .split(/\r?\n/)
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => {
      const i = line.indexOf('=');
      return [
        line.slice(0, i),
        line
          .slice(i + 1)
          .replace(/\\r\\n$/, '')
          .replace(/\\([:= ])/g, '$1'),
      ];
    }),
);
export const keys = (purpose) => Keyset.fromJSON(vectors['keyset.' + purpose]);
