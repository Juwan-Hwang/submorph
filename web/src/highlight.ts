/**
 * Minimal, safe syntax highlighting for YAML, JSON and INI-style configs.
 * Every character of the input is HTML-escaped; only our own <span> tags are added.
 */
import type { Syntax } from './engine';

/** Above this many characters, output is escaped but not coloured. */
export const HIGHLIGHT_LIMIT = 400_000;

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
}

const span = (cls: string, text: string) => (text ? `<span class="hl-${cls}">${escapeHtml(text)}</span>` : '');

function scalar(v: string): string {
  const t = v.trim();
  if (!t) return escapeHtml(v);
  const lead = v.slice(0, v.indexOf(t));
  const trail = v.slice(lead.length + t.length);
  let cls = 'str';
  if (/^-?\d+(\.\d+)?$/.test(t)) cls = 'num';
  else if (/^(true|false|null|~|yes|no|on|off)$/i.test(t)) cls = 'bool';
  else if (/^["'].*["']$/.test(t)) cls = 'str';
  else if (/^[[{]/.test(t)) cls = 'punct';
  return escapeHtml(lead) + span(cls, t) + escapeHtml(trail);
}

/** Split a trailing ` # comment` that is not inside quotes. */
function splitComment(line: string, marks: string): [string, string] {
  let q: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (marks.includes(c) && (i === 0 || /\s/.test(line[i - 1]))) return [line.slice(0, i), line.slice(i)];
  }
  return [line, ''];
}

function yamlLine(line: string): string {
  const [code, comment] = splitComment(line, '#');
  const m = /^(\s*)(- )?((?:"[^"]*"|'[^']*'|[^\s:#][^:#]*?)\s*:)(?=\s|$)(.*)$/.exec(code);
  let out: string;
  if (m) out = escapeHtml(m[1]) + span('punct', m[2] ?? '') + span('key', m[3]) + scalar(m[4]);
  else {
    const d = /^(\s*)(- )(.*)$/.exec(code);
    out = d ? escapeHtml(d[1]) + span('punct', d[2]) + scalar(d[3]) : scalar(code);
  }
  return out + span('comment', comment);
}

function jsonHighlight(text: string): string {
  const re = /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}[\],])/g;
  let out = '';
  let last = 0;
  for (const m of text.matchAll(re)) {
    out += escapeHtml(text.slice(last, m.index));
    if (m[1]) out += m[2] ? span('key', m[1]) + escapeHtml(m[2]) : span('str', m[1]);
    else if (m[3]) out += span('num', m[3]);
    else if (m[4]) out += span('bool', m[4]);
    else out += span('punct', m[5]);
    last = (m.index ?? 0) + m[0].length;
  }
  return out + escapeHtml(text.slice(last));
}

function iniLine(line: string): string {
  const t = line.trim();
  if (/^[#;]/.test(t) || t.startsWith('//')) return span('comment', line);
  if (/^\[[^\]]+\]$/.test(t)) return span('section', line);
  const eq = line.indexOf('=');
  if (eq > 0) {
    const value = line.slice(eq + 1);
    const parts = value.split(',').map((p, i) => {
      const kv = /^(\s*)([\w-]+)(\s*=\s*)(.*)$/.exec(p);
      if (kv) return escapeHtml(kv[1]) + span('attr', kv[2]) + escapeHtml(kv[3]) + scalar(kv[4]);
      return i === 0 ? span('type', p) : scalar(p);
    });
    return span('key', line.slice(0, eq)) + span('punct', '=') + parts.join(span('punct', ','));
  }
  // rule lines: TYPE,value,POLICY
  const r = /^(\s*)([A-Za-z-]+)(,.*)$/.exec(line);
  if (r) return escapeHtml(r[1]) + span('type', r[2]) + escapeHtml(r[3]);
  return escapeHtml(line);
}

export function highlight(text: string, syntax: Syntax): string {
  if (text.length > HIGHLIGHT_LIMIT || syntax === 'text') return escapeHtml(text);
  if (syntax === 'json') return jsonHighlight(text);
  const fn = syntax === 'yaml' ? yamlLine : iniLine;
  return text.split('\n').map(fn).join('\n');
}
