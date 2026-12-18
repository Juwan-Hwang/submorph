import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { UI_TARGETS } from '../src/engine';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

describe('index.html', () => {
  it('lists every client in the rail, in UI order (legacy clients late)', () => {
    const ids = [...html.matchAll(/<label class="target" for="target-([\w-]+)"[^>]*>.*?<span class="t-name">([^<]+)/g)].map((m) => [m[1], m[2]]);
    expect(ids).toEqual(UI_TARGETS.map((t) => [t.id, t.name]));
  });
});
