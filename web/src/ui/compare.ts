/**
 * The Changes tab (lazy-loaded): a line diff of the current config against
 * the previous config of the same client, or a pinned baseline. Unified or
 * side by side, unchanged runs collapsed.
 */
import { t } from '../i18n';
import { diffLines, hunks, type Op } from './diff';
import { h } from './dom';

export interface CompareProps {
  before: string | null;
  after: string | null;
  pinned: boolean;
  view: 'unified' | 'split';
  target: string;
  onPin: () => void;
  onView: (v: 'unified' | 'split') => void;
  onCount: (n: number) => void;
}

const MAX_ROWS = 4000;

function line(o: Op): HTMLElement {
  const sign = o.t === 'add' ? '+' : o.t === 'del' ? '−' : ' ';
  return h(
    'div',
    { class: `dl ${o.t}` },
    h('span', { class: 'n', text: o.t === 'add' ? '' : o.a + 1 }),
    h('span', { class: 'n', text: o.t === 'del' ? '' : o.b + 1 }),
    h('span', { class: 's', 'aria-hidden': 'true', text: sign }),
    h('span', { class: 'c', text: o.text || ' ' }),
  );
}

/** Pairs deletions with the additions that follow them, for the side-by-side view. */
function splitRows(ops: Op[]): HTMLElement[] {
  const rows: HTMLElement[] = [];
  for (let i = 0; i < ops.length; ) {
    if (ops[i].t === 'eq') {
      const o = ops[i++];
      rows.push(h('div', { class: 'dl' }, h('span', { class: 'n', text: o.a + 1 }), h('span', { class: 'side', text: o.text || ' ' }), h('span', { class: 'n', text: o.b + 1 }), h('span', { class: 'side', text: o.text || ' ' })));
      continue;
    }
    const dels: Op[] = [];
    const adds: Op[] = [];
    while (i < ops.length && ops[i].t === 'del') dels.push(ops[i++]);
    while (i < ops.length && ops[i].t === 'add') adds.push(ops[i++]);
    for (let k = 0; k < Math.max(dels.length, adds.length); k++) {
      const d = dels[k];
      const a = adds[k];
      rows.push(
        h(
          'div',
          { class: 'dl' },
          h('span', { class: 'n', text: d ? d.a + 1 : '' }),
          h('span', { class: `side${d ? ' del' : ''}`, text: d ? d.text || ' ' : '' }),
          h('span', { class: 'n', text: a ? a.b + 1 : '' }),
          h('span', { class: `side${a ? ' add' : ''}`, text: a ? a.text || ' ' : '' }),
        ),
      );
    }
  }
  return rows;
}

export function renderDiff(p: CompareProps) {
  const bar = document.getElementById('compare-bar')!;
  const box = document.getElementById('diff')!;
  const views = h('div', { class: 'seg seg-sm', role: 'radiogroup', 'aria-label': t('compare.view') });
  for (const [v, k] of [
    ['unified', 'compare.unified'],
    ['split', 'compare.split'],
  ] as const) {
    const b = h('button', { type: 'button', role: 'radio', 'aria-checked': String(p.view === v), text: t(k) });
    b.addEventListener('click', () => p.onView(v));
    views.append(b);
  }
  const pin = h('button', { type: 'button', class: 'btn small', disabled: !p.after, text: t(p.pinned ? 'compare.unpin' : 'compare.pin') });
  pin.addEventListener('click', p.onPin);
  const title = h('span', { class: 'title', text: t(p.pinned ? 'compare.titlePinned' : 'compare.title', { target: p.target }) });

  if (!p.after || p.before === null) {
    bar.replaceChildren(title, pin);
    box.replaceChildren();
    box.append(h('p', { class: 'empty-note', text: t('compare.empty', { target: p.target }) }));
    p.onCount(0);
    return;
  }
  const d = diffLines(p.before, p.after);
  p.onCount(d.added + d.removed);
  const stat = h('span', { class: 'diffstat', 'aria-label': `${t('compare.added', { n: d.added })}, ${t('compare.removed', { n: d.removed })}` }, h('span', { class: 'add', text: `+${d.added}` }), h('span', { class: 'del', text: `−${d.removed}` }));
  bar.replaceChildren(title, stat, views, pin);
  if (!d.added && !d.removed) {
    box.replaceChildren(h('p', { class: 'empty-note', text: t('compare.same') }));
    return;
  }
  const hs = hunks(d.ops, 3);
  const frag = document.createDocumentFragment();
  if (d.approximate) frag.append(h('div', { class: 'dl skip', text: t('compare.approx') }));
  let prev = 0;
  let rows = 0;
  for (const hk of hs) {
    if (hk.start > prev) frag.append(h('div', { class: 'dl skip', text: t('compare.skipped', { n: hk.start - prev }) }));
    const ops = d.ops.slice(hk.start, hk.end);
    const els = p.view === 'split' ? splitRows(ops) : ops.map(line);
    frag.append(...els);
    rows += els.length;
    prev = hk.end;
    if (rows > MAX_ROWS) break;
  }
  if (prev < d.ops.length) frag.append(h('div', { class: 'dl skip', text: t('compare.skipped', { n: d.ops.length - prev }) }));
  box.className = `diff-wrap${p.view === 'split' ? ' split' : ''}`;
  box.replaceChildren(frag);
}
