import { describe, expect, it } from 'vitest';
import jsQR from 'jsqr';
import { encodeQr, qrPixels, qrSvg } from '../src/qr';
import { shadowrocketLink, quantumultXLink } from '../src/schemes';

function decode(text: string, ecc: 'L' | 'M' | 'Q' | 'H' = 'M'): string | undefined {
  const qr = encodeQr(text, ecc);
  const { data, width, height } = qrPixels(qr, 3);
  return jsQR(data, width, height)?.data;
}

describe('QR encoder', () => {
  it('round-trips short ASCII', () => {
    expect(decode('https://example.com/')).toBe('https://example.com/');
  });
  it('round-trips UTF-8', () => {
    const s = '订阅 🇭🇰 HK 01 — 测试';
    expect(decode(s)).toBe(s);
  });
  it.each(['L', 'M', 'Q', 'H'] as const)('round-trips with ECC %s', (ecc) => {
    const s = 'sub-' + 'x'.repeat(90);
    expect(decode(s, ecc)).toBe(s);
  });
  it('round-trips long import links across many versions', () => {
    const url = 'https://sub.example.com/sub?target=sing-box&url=' + encodeURIComponent('https://sub.example.com/api/v1/client/subscribe?token=demo');
    for (const s of [shadowrocketLink(url, 'Demo'), quantumultXLink(url, 'Demo'), url.repeat(4), 'a'.repeat(1200)]) {
      expect(decode(s)).toBe(s);
    }
  });
  it('picks the smallest version', () => {
    expect(encodeQr('hi').version).toBe(1);
    expect(encodeQr('x'.repeat(15), 'M').version).toBe(2);
  });
  it('rejects overlong text', () => {
    expect(() => encodeQr('x'.repeat(3000), 'H')).toThrow(RangeError);
  });
  it('renders SVG', () => {
    expect(qrSvg(encodeQr('hi'))).toMatch(/^<svg[^>]+viewBox="0 0 29 29"/);
  });
});
