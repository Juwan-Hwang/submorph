/** Nodes and Matrix tabs (lazy-loaded): virtualised tables. */
import { TARGETS, type NodeInfo, type TargetId } from '../engine';
import { t, type Key } from '../i18n';
import { state, type NodeFilter } from '../state';
import { $, h } from './dom';
import { nodeStates, type NodeState } from './summary';
import { VirtualList } from './virtual';

const targetInfo = (id: TargetId) => TARGETS.find((x) => x.id === id)!;

/* nodes */
let nodeList: VirtualList | null = null;
let shownNodes: NodeInfo[] = [];
let shownStates = new Map<string, NodeState>();

function nodeReason(name: string): string | undefined {
  return state.result?.diagnostics.find((d) => d.node === name && (d.level === 'error' || d.level === 'warning'))?.message;
}

function nodeRow(i: number): HTMLElement {
  const n = shownNodes[i];
  const st = shownStates.get(n.name) ?? (n.keptByTarget ? 'clean' : 'dropped');
  const reason = st === 'clean' ? undefined : nodeReason(n.name);
  const label: Key = st === 'clean' ? 'nodes.kept' : st === 'approx' ? 'nodes.approx' : 'nodes.dropped';
  return h(
    'tr',
    {},
    h('td', { title: n.name, text: n.name }),
    h('td', {}, h('span', { class: 'proto', text: n.protocol })),
    h('td', { class: 'mono', text: n.server ? `${n.server}${n.port ? ':' + n.port : ''}` : '—' }),
    h('td', { title: reason }, h('span', { class: `pill ${st}`, text: t(label) }), reason ? h('span', { class: 'reason', text: reason.replace(/^(node )?dropped:\s*/, '') }) : null),
  );
}

export function renderNodes() {
  const r = state.result;
  const nodes = r?.nodes ?? [];
  shownStates = r ? nodeStates(r) : new Map();
  const protoSel = $<HTMLSelectElement>('node-proto');
  const protos = [...new Set(nodes.map((n) => n.protocol))].sort();
  if (state.nodeProto && !protos.includes(state.nodeProto)) state.nodeProto = '';
  protoSel.replaceChildren(h('option', { value: '', text: t('nodes.anyProtocol') }), ...protos.map((p) => h('option', { value: p, text: p })));
  protoSel.value = state.nodeProto;
  const counts = { all: nodes.length, clean: 0, approx: 0, dropped: 0 } as Record<NodeFilter, number>;
  for (const n of nodes) counts[shownStates.get(n.name) ?? 'clean']++;
  const filters: [NodeFilter, Key][] = [
    ['all', 'nodes.all'],
    ['clean', 'nodes.kept'],
    ['approx', 'nodes.approx'],
    ['dropped', 'nodes.dropped'],
  ];
  $('node-filter').replaceChildren(
    ...filters.map(([f, k]) => {
      const b = h('button', { type: 'button', role: 'radio', 'aria-checked': String(state.nodeFilter === f) }, t(k), h('span', { class: 'count', text: counts[f] }));
      b.addEventListener('click', () => {
        state.nodeFilter = f;
        renderNodes();
      });
      return b;
    }),
  );
  const q = state.nodeQuery.trim().toLowerCase();
  shownNodes = nodes.filter(
    (n) =>
      (state.nodeFilter === 'all' || (shownStates.get(n.name) ?? 'clean') === state.nodeFilter) &&
      (!state.nodeProto || n.protocol === state.nodeProto) &&
      (!q || n.name.toLowerCase().includes(q) || (n.server ?? '').toLowerCase().includes(q) || n.protocol.includes(q)),
  );
  $('node-count').textContent = nodes.length ? t('nodes.count', { shown: shownNodes.length, total: nodes.length }) : '';
  const tbody = $('node-rows');
  if (!shownNodes.length) {
    tbody.replaceChildren(h('tr', { class: 'empty-row' }, h('td', { colspan: '4', text: state.result ? t('nodes.none') : t('output.empty') })));
    return;
  }
  if (!nodeList)
    nodeList = new VirtualList({
      scroller: $('nodes-scroll'),
      body: tbody,
      rowHeight: 40,
      threshold: 300,
      render: nodeRow,
      spacer: (px) => h('tr', { class: 'spacer', 'aria-hidden': 'true' }, h('td', { colspan: '4', style: `height:${px}px` })),
      offset: () => 33,
    });
  nodeList.set(shownNodes.length);
}

/* matrix */
let matrixList: VirtualList | null = null;
export function renderMatrix() {
  const table = $('matrix');
  const m = state.matrix;
  if (!m || !m.rows.length || !state.result) {
    matrixList = null;
    table.replaceChildren(h('caption', { id: 'matrix-caption', text: t('output.empty') }));
    return;
  }
  const cur = m.targets.indexOf(state.target);
  const head = h(
    'tr',
    {},
    h('th', { scope: 'col', class: 'corner', text: t('matrix.node') }),
    ...m.targets.map((id, i) => h('th', { scope: 'col', class: i === cur ? 'cur' : undefined, text: targetInfo(id).name })),
  );
  const foot = h(
    'tr',
    {},
    h('th', { scope: 'row', text: t('matrix.total') }),
    ...m.totals.map((n, i) => h('td', { class: i === cur ? 'cur' : undefined, text: `${n}/${m.rows.length}` })),
  );
  const body = h('tbody');
  table.replaceChildren(h('caption', { id: 'matrix-caption', text: t('matrix.caption') }), h('thead', {}, head), body, h('tfoot', {}, foot));
  const row = (i: number) => {
    const r = m.rows[i];
    return h(
      'tr',
      {},
      h('th', { scope: 'row', title: `${r.name} · ${r.protocol}`, text: r.name }),
      ...r.cells.map((c, j) => {
        const why = c?.replace(/^(node )?dropped:\s*/, '');
        return h(
          'td',
          { class: j === cur ? 'cur' : undefined },
          c ? h('span', { class: 'cell no', tabindex: '0', title: why, 'aria-label': why, text: '✕' }) : h('span', { class: 'cell ok', 'aria-label': t('matrix.keptCell'), text: '✓' }),
        );
      }),
    );
  };
  matrixList = new VirtualList({
    scroller: $('matrix-scroll'),
    body,
    rowHeight: 34,
    threshold: 300,
    render: row,
    spacer: (px) => h('tr', { class: 'spacer', 'aria-hidden': 'true' }, h('td', { colspan: String(m.targets.length + 1), style: `height:${px}px` })),
    offset: () => 33,
  });
  matrixList.set(m.rows.length);
}

