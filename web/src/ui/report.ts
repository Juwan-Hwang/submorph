/**
 * The Report tab: every diagnostic, grouped by the node it is about (config
 * notes first, worst first), filterable by level and searchable, with the
 * meaning of each label one click away.
 */
import type { ConvertResult, DiagnosticKind, Level } from '../engine';
import { t, type Key } from '../i18n';
import { h } from './dom';
import { groupDiagnostics } from './summary';
import type { Removed } from '../state';

export interface ReportProps {
  result: ConvertResult | null;
  removed: Removed[];
  levels: Set<Level>;
  query: string;
  target: string;
  onFilter: (levels: Set<Level>, query: string) => void;
}

const LEVELS: Level[] = ['error', 'warning', 'info'];
const KINDS: DiagnosticKind[] = ['unsupported', 'approximated', 'field-dropped', 'renamed', 'repaired', 'invalid'];
/** Groups rendered before a "show more" button, so a 5000-node report stays instant. */
const PAGE = 200;
let shown = PAGE;
let lastResult: ConvertResult | null = null;
let current: ReportProps;

export function renderReport(p: ReportProps) {
  const diags = p.result?.diagnostics ?? [];
  if (p.result !== lastResult) {
    shown = PAGE;
    lastResult = p.result;
  }
  const bar = document.getElementById('diag-filter')!;
  const list = document.getElementById('diag-list')!;
  const counts = { error: 0, warning: 0, info: 0 } as Record<Level, number>;
  for (const d of diags) counts[d.level]++;
  const chips = LEVELS.map((lv) => {
    const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(p.levels.has(lv)) }, t(`diag.${lv}` as Key), h('span', { class: 'count', text: counts[lv] }));
    b.addEventListener('click', () => {
      const next = new Set(p.levels);
      if (next.has(lv)) next.delete(lv);
      else next.add(lv);
      p.onFilter(next, p.query);
    });
    return b;
  });
  let box = bar.querySelector<HTMLElement>('.chips');
  let search = bar.querySelector<HTMLInputElement>('input');
  if (!box || !search) {
    box = h('div', { class: 'chips' });
    const s = (search = h('input', { type: 'search', autocomplete: 'off' }));
    let timer = 0;
    s.addEventListener('input', () => {
      clearTimeout(timer);
      timer = window.setTimeout(() => current.onFilter(current.levels, s.value), 120);
    });
    bar.replaceChildren(box, h('label', { class: 'search' }, s));
  }
  current = p;
  search.placeholder = t('report.search');
  search.setAttribute('aria-label', t('report.search'));
  box.replaceChildren(...chips);
  if (document.activeElement !== search) search.value = p.query;

  if (!p.result) {
    list.replaceChildren(h('p', { class: 'empty-note', text: t('output.empty') }));
    return;
  }
  const q = p.query.trim().toLowerCase();
  const groups = groupDiagnostics(p.result, p.levels).filter(
    (g) => !q || (g.node ?? '').toLowerCase().includes(q) || g.items.some((d) => `${d.message} ${d.location ?? ''} ${d.field ?? ''}`.toLowerCase().includes(q)),
  );
  const kids: Node[] = [];
  if (!diags.length && !p.removed.length) kids.push(h('div', { class: 'empty-note' }, h('b', { text: '✓' }), t('diag.none')));
  for (const g of groups.slice(0, shown)) {
    const head = h(
      'div',
      { class: 'rgroup-head' },
      h('span', { class: 'name', text: g.node ?? t('report.config') }),
      g.protocol ? h('span', { class: 'proto', text: g.protocol }) : null,
      g.state ? h('span', { class: `pill ${g.state}`, text: t(g.state === 'clean' ? 'nodes.kept' : g.state === 'approx' ? 'nodes.approx' : 'nodes.dropped') }) : null,
    );
    kids.push(
      h(
        'section',
        { class: 'rgroup', 'data-level': g.level, 'aria-label': g.node ?? t('report.config') },
        head,
        ...g.items.map((d) =>
          h(
            'div',
            { class: `ritem ${d.level}` },
            h('span', { class: 'lv', text: d.kind ? t(`report.kindLabel.${d.kind}` as Key) : t(`diag.${d.level}` as Key) }),
            h('span', { class: 'where', text: [d.location, d.field && `· ${d.field}`].filter(Boolean).join(' ') || '—' }),
            h('span', { class: 'msg', text: d.message }),
          ),
        ),
      ),
    );
  }
  if (groups.length > shown) {
    const more = h('button', { type: 'button', class: 'btn' }, `+${groups.length - shown}`);
    more.addEventListener('click', () => {
      shown += PAGE * 5;
      p.onFilter(p.levels, p.query);
    });
    kids.push(more);
  }
  if (p.removed.length && p.levels.has('info')) {
    kids.push(
      h(
        'section',
        { class: 'rgroup', 'data-level': 'info', 'aria-label': t('report.processing') },
        h('div', { class: 'rgroup-head' }, h('span', { class: 'name', text: t('report.processing') }), h('span', { class: 'count', text: p.removed.length })),
        ...p.removed.slice(0, shown).map((r) =>
          h('div', { class: 'ritem info' }, h('span', { class: 'lv', text: r.protocol }), h('span', { class: 'where', text: r.name }), h('span', { class: 'msg', text: t('proc.removed', { reason: r.reason }) })),
        ),
      ),
    );
  }
  kids.push(
    h(
      'details',
      { class: 'legend-explain' },
      h('summary', { text: t('report.explain') }),
      h('dl', {}, ...KINDS.flatMap((k) => [h('dt', { text: t(`report.kindLabel.${k}` as Key) }), h('dd', { text: t(`report.kind.${k}` as Key) })])),
    ),
  );
  list.replaceChildren(...kids);
}
