import { describe, expect, it } from 'vitest';
import { escapeHtml, highlight, HIGHLIGHT_LIMIT } from '../src/highlight';

const strip = (html: string) => html.replace(/<span class="hl-[a-z]+">|<\/span>/g, '');
const unescape = (s: string) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

describe('highlight', () => {
  const evil = `<script>alert("x")</script> & 'q'`;
  const samples: [string, 'yaml' | 'json' | 'ini' | 'text'][] = [
    [`proxies:\n  - { name: "${evil}", type: ss } # c <b>\nkey: 12\nflag: true`, 'yaml'],
    [JSON.stringify({ tag: evil, n: 1.5, ok: false, x: null }, null, 2), 'json'],
    [`[Proxy]\n${evil} = ss, a.example.com, 1, password=${evil}\n# <i>\nGEOIP,CN,DIRECT`, 'ini'],
    [evil, 'text'],
  ];
  it.each(samples)('escapes everything and preserves text (%#)', (src, syntax) => {
    const html = highlight(src, syntax);
    expect(html).not.toMatch(/<(?!\/?span)/);
    expect(unescape(strip(html))).toBe(src);
  });
  it('colours keys, numbers and sections', () => {
    expect(highlight('a: 1', 'yaml')).toContain('<span class="hl-key">a:</span>');
    expect(highlight('a: 1', 'yaml')).toContain('<span class="hl-num">1</span>');
    expect(highlight('{"a": true}', 'json')).toContain('<span class="hl-bool">true</span>');
    expect(highlight('[Rule]', 'ini')).toContain('hl-section');
  });
  it('skips colouring above the size limit', () => {
    const big = 'a: 1\n'.repeat(HIGHLIGHT_LIMIT / 4);
    expect(highlight(big, 'yaml')).toBe(escapeHtml(big));
  });
});
