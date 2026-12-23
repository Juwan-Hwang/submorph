import './styles.css';
import { EngineError, TARGETS, UI_TARGETS, type ConvertResult, type Diagnostic, type NodeInfo, type TargetId } from './engine';
import { getLang, has, initLang, loadLang, loadMore, moreLoaded, setLang, t, type Key } from './i18n';
import { EngineClient } from './workerClient';
import { registerServiceWorker } from './sw-register';
import { $, copyText, h, icon, reducedMotion, store } from './ui/dom';
import { countLines, formatBytes, formatMs, looksLikeSubscriptionUrl, utf8Length } from './ui/format';
import { DEFAULT_OPS, activeOps } from './ui/ops';
import type { SingBox } from './ui/pipeline';
import type { VirtualList } from './ui/virtual';
import { TABS, effectiveOptions, state, type NodeFilter, type Removed, type Tab, type Theme } from './state';

const MAX_FILE = 8 * 1024 * 1024;
const DEBOUNCE_MS = 200;
/** Above this many output lines the code view only renders what is visible. */
const VIRTUAL_LINES = 1500;
const isMac = typeof navigator !== 'undefined' && /Mac|iP(hone|ad|od)/.test(navigator.platform || navigator.userAgent);
const MOD = isMac ? '⌘' : 'Ctrl';

const engine = new EngineClient();
const targetInfo = (id: TargetId) => TARGETS.find((x) => x.id === id)!;

/* ---------- toast & button feedback ---------- */
let toastTimer = 0;
export function toast(msg: string) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.classList.remove('show'), 1800);
}
function flashDone(btn: HTMLElement, label?: string) {
  btn.classList.add('done');
  const span = btn.querySelector<HTMLElement>('span:not(.sr-only)');
  const old = span?.textContent;
  if (span && label) span.textContent = label;
  setTimeout(() => {
    btn.classList.remove('done');
    if (span && old != null) span.textContent = old;
  }, 1400);
}

/** Loads an on-demand view together with its strings. */
async function withStrings<T>(mod: Promise<T>): Promise<T> {
  const first = !moreLoaded();
  const [m] = await Promise.all([mod, loadMore()]);
  if (first) applyI18n();
  return m;
}

/* ---------- node processing pipeline ---------- */
interface Prepared {
  input: string;
  notes: Diagnostic[];
  lost: NodeInfo[];
  removed: Removed[];
}
const pivotCache = new Map<string, Promise<ConvertResult>>();
function pivot(src: string): Promise<ConvertResult> {
  let p = pivotCache.get(src);
  if (!p) {
    p = engine.convert({ input: src, target: 'sing-box', options: { add_defaults: false, strict: false } });
    pivotCache.set(src, p);
    p.catch(() => pivotCache.delete(src));
    if (pivotCache.size > 6) pivotCache.delete(pivotCache.keys().next().value!);
  }
  return p;
}
const sources = () => [state.input, ...state.extra].filter((s) => s.trim());
const needsPipeline = () => activeOps(state.ops).length > 0 || sources().length > 1;

async function prepare(): Promise<Prepared> {
  const srcs = sources();
  if (!needsPipeline()) return { input: srcs[0], notes: [], lost: [], removed: [] };
  const [{ applyOps, mergeConfigs }, pivots] = await Promise.all([withStrings(import('./ui/pipeline')), Promise.all(srcs.map(pivot))]);
  const notes: Diagnostic[] = [];
  const lost: NodeInfo[] = [];
  pivots.forEach((p, i) => {
    for (const n of p.nodes) {
      if (n.keptByTarget) continue;
      const why = p.diagnostics.find((d) => d.node === n.name && d.level === 'error')?.message ?? 'sing-box cannot hold this node';
      lost.push({ ...n, keptByTarget: false });
      notes.push({ level: 'error', kind: 'unsupported', node: n.name, location: srcs.length > 1 ? `source #${i + 1}` : 'node processing', message: t('proc.pivotDropped', { msg: why.replace(/^node dropped:\s*/, '') }) });
    }
  });
  const merged = mergeConfigs(
    pivots.map((p) => JSON.parse(p.output) as SingBox),
    pivots.map((p) => p.sourceFormat),
  );
  const applied = applyOps(merged.cfg, state.ops);
  notes.push(...merged.notes, ...applied.notes);
  if (effectiveOptions().strict === true && lost.length) throw new EngineError('strict', `${lost.length} node(s) cannot pass through node processing`);
  return { input: JSON.stringify(applied.cfg), notes, lost, removed: applied.removed };
}

/* ---------- conversion ---------- */
// The result view (highlighter, virtual list, summary) loads alongside the first conversion,
// so the empty page does not pay for it. `V` is set before any result is rendered.
let V: typeof import('./ui/view');
let viewP: Promise<unknown> | null = null;
const loadView = () => (viewP ??= import('./ui/view').then((m) => (V = m)));

let convertSeq = 0;
let debounceTimer = 0;
let busyTimer = 0;
let lastInput = '';

function setBusy(on: boolean) {
  state.busy = on;
  clearTimeout(busyTimer);
  // Only show progress for conversions that take a noticeable time: no flicker.
  if (on) busyTimer = window.setTimeout(() => document.querySelector('.result')?.classList.add('busy'), 140);
  else document.querySelector('.result')?.classList.remove('busy');
}

async function runConvert() {
  clearTimeout(debounceTimer);
  const seq = ++convertSeq;
  void renderLinkCard();
  if (!sources().length || (looksLikeSubscriptionUrl(state.input) && !state.extra.length)) {
    state.result = null;
    state.error = null;
    state.matrix = null;
    state.removed = [];
    setBusy(false);
    renderAll();
    return;
  }
  setBusy(true);
  const view = loadView();
  const target = state.target;
  const options = effectiveOptions();
  let prepared: Prepared;
  try {
    prepared = await prepare();
    const [r] = await Promise.all([engine.convert({ input: prepared.input, target, options }), view]);
    if (seq !== convertSeq) return;
    if (state.result && state.resultTarget === target && state.result.output !== r.output) state.baseline.set(target, state.result.output);
    state.result = { ...r, diagnostics: [...prepared.notes, ...r.diagnostics], nodes: [...r.nodes, ...prepared.lost] };
    state.resultTarget = target;
    state.removed = prepared.removed;
    state.lost = prepared.lost.length;
    state.error = null;
  } catch (e) {
    if (seq !== convertSeq) return;
    state.result = null;
    state.removed = [];
    state.error = e instanceof EngineError ? e : new EngineError('internal', String(e));
    setBusy(false);
    renderAll();
    return;
  }
  setBusy(false);
  renderAll(true);
  if (lastInput === prepared.input && state.matrix) return;
  try {
    const m = await engine.matrix({ input: prepared.input, options });
    if (seq !== convertSeq) return;
    state.matrix = m;
    lastInput = prepared.input;
    renderRail();
    renderDock();
    if (state.tab === 'matrix') void renderMatrix();
  } catch {
    /* the main conversion reports errors */
  }
}

function scheduleConvert(ms = DEBOUNCE_MS) {
  clearTimeout(debounceTimer);
  debounceTimer = window.setTimeout(runConvert, ms);
}

/* ---------- i18n ---------- */
function applyI18n() {
  document.documentElement.lang = getLang() === 'zh' ? 'zh-CN' : 'en';
  // Keys of the on-demand views fill in once their strings have loaded (see `withStrings`).
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n]')) if (has(el.dataset.i18n as Key)) el.textContent = t(el.dataset.i18n as Key);
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n-label]')) if (has(el.dataset.i18nLabel as Key)) el.setAttribute('aria-label', t(el.dataset.i18nLabel as Key));
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n-title]')) if (has(el.dataset.i18nTitle as Key)) el.title = t(el.dataset.i18nTitle as Key);
  $('lang').textContent = t('lang.toggle');
  $('lang').setAttribute('aria-label', `${t('lang.toggle')} — ${t('lang.label')}`);
  $('dock').setAttribute('aria-label', t('dock.label'));
  $<HTMLTextAreaElement>('input').placeholder = t('input.placeholder');
  $<HTMLInputElement>('url').placeholder = t('input.urlPlaceholder');
  $<HTMLInputElement>('node-search').placeholder = t('nodes.search');
  renderKeys();
}

function renderKeys() {
  const k = (...keys: string[]) => keys.map((x) => h('kbd', { text: x }));
  $('keys').replaceChildren(
    h('span', { class: 'eyebrow' }, t('keys.title')),
    h('span', {}, ...k(MOD, 'K'), ` ${t('keys.palette')}`),
    h('span', {}, ...k(MOD, '↵'), ` ${t('keys.convert')}`),
    h('span', {}, ...k(MOD, 'S'), ` ${t('keys.save')}`),
    h('span', {}, ...k('/'), ` ${t('keys.search')}`),
    h('span', {}, ...k('Alt', '↑↓'), ` ${t('keys.target')}`),
    h('span', {}, ...k('Alt', '1–6'), ` ${t('keys.tabs')}`),
  );
}

/* ---------- rendering ---------- */
function renderAll(fresh = false) {
  $('app').classList.toggle('is-empty', !state.result && !state.error);
  if (state.result || state.error) document.documentElement.classList.remove('boot-filled');
  renderRail();
  renderStatus();
  renderSummary(fresh);
  renderOutput();
  renderCounts();
  if (state.tab === 'nodes') void renderNodes();
  if (state.tab === 'diagnostics') void renderDiagnostics();
  if (state.tab === 'matrix') void renderMatrix();
  if (state.tab === 'compare') void renderCompare();
  if (state.tab === 'share') void renderShare();
  renderInputMeta();
  renderDock();
  autolinkMod?.refreshAutolink();
}

function renderInputMeta() {
  const s = state.input;
  $('input-meta').textContent = s ? t('input.meta', { lines: countLines(s).toLocaleString(), size: formatBytes(utf8Length(s)) }) : '';
  $('input-hint').textContent = s ? t('input.hint').replace('Ctrl', MOD) : '';
}

function renderRail() {
  const list = $('targets');
  const m = state.matrix;
  const total = (m?.rows.length ?? 0) + (m ? state.lost : 0);
  // The labels are in index.html so the rail has its size before any script runs.
  if (!list.dataset.wired) {
    list.dataset.wired = '1';
    for (const input of list.querySelectorAll<HTMLInputElement>('input')) input.addEventListener('change', () => selectTarget(input.value as TargetId));
  }
  for (const lab of list.querySelectorAll<HTMLLabelElement>('.target')) {
    const id = lab.dataset.id as TargetId;
    const ti = m ? m.targets.indexOf(id) : -1;
    const kept = ti >= 0 ? m!.totals[ti] : 0;
    lab.querySelector('input')!.checked = id === state.target;
    const count = lab.querySelector<HTMLElement>('.t-count')!;
    const meter = lab.querySelector<HTMLElement>('.t-meter i')!;
    lab.classList.remove('partial', 'none');
    if (total > 0 && state.result) {
      count.textContent = `${kept}/${total}`;
      lab.querySelector('input')!.setAttribute('aria-description', t('rail.kept', { kept, total }));
      meter.style.setProperty('--kept', `${(kept / total) * 100}%`);
      if (kept === 0) lab.classList.add('none');
      else if (kept < total) lab.classList.add('partial');
    } else {
      count.textContent = '';
      lab.querySelector('input')!.removeAttribute('aria-description');
      meter.style.setProperty('--kept', '0%');
    }
  }
}

function renderStatus() {
  const r = state.result;
  const badge = $('source-badge');
  const fmt = r?.sourceFormat;
  badge.classList.toggle('on', !!fmt);
  badge.replaceChildren(fmt ? h('span', {}, `${t('source.detected')} `, h('b', { text: t(`source.${fmt}` as Key) })) : state.input ? '' : t('source.none'));
  const tm = $('timing');
  tm.textContent = r ? t('output.timing', { ms: formatMs(r.ms), size: formatBytes(utf8Length(r.output)) }) : '';
  if (r) {
    tm.classList.add('flash');
    requestAnimationFrame(() => requestAnimationFrame(() => tm.classList.remove('flash')));
  }
  const ext = r?.fileExt ?? targetInfo(state.target).fileExt;
  $('download-label').textContent = t('output.download', { ext });
  for (const id of ['copy', 'download', 'dock-copy', 'dock-download']) $<HTMLButtonElement>(id).disabled = !r;
}

let tallyAnim = 0;
function animateNumber(el: HTMLElement, to: number) {
  const from = Number(el.dataset.v ?? to);
  el.dataset.v = String(to);
  cancelAnimationFrame(tallyAnim);
  if (reducedMotion() || from === to) {
    el.textContent = String(to);
    return;
  }
  const t0 = performance.now();
  const step = (now: number) => {
    const k = Math.min(1, (now - t0) / 360);
    const e = 1 - Math.pow(1 - k, 3);
    el.textContent = String(Math.round(from + (to - from) * e));
    if (k < 1) tallyAnim = requestAnimationFrame(step);
  };
  tallyAnim = requestAnimationFrame(step);
}

function renderSummary(fresh = false) {
  const r = state.result;
  const box = $('summary');
  box.classList.toggle('idle', !r);
  box.classList.toggle('failed', !!state.error);
  if (!r) {
    // The band keeps its place before there is a result, so nothing shifts when one arrives.
    $('tally-kept').textContent = '0';
    delete $('tally-kept').dataset.v;
    $('tally-total').textContent = '0';
    $('route-from').textContent = state.error ? t('error.titleOther') : t('source.none');
    $('route-to').textContent = targetInfo(state.target).name;
    for (const c of ['k', 'a', 'd']) $('segbar').querySelector<HTMLElement>(`.${c}`)!.style.setProperty('--w', '0%');
    $('segbar').setAttribute('aria-label', t('source.none'));
    $('notice').replaceChildren();
    delete $('notice').dataset.tone;
    return;
  }
  const s = V.summarize(r);
  const info = targetInfo(state.target);
  $('route-from').textContent = t(`source.${r.sourceFormat}` as Key);
  $('route-to').textContent = info.name;
  const kept = s.total - s.dropped;
  animateNumber($('tally-kept'), kept);
  if (!fresh) $('tally-kept').textContent = String(kept);
  $('tally-total').textContent = String(s.total);
  $('tally-label').textContent = t('summary.kept');
  const pct = (n: number) => (s.total ? `${(n / s.total) * 100}%` : '0%');
  const bar = $('segbar');
  bar.querySelector<HTMLElement>('.k')!.style.setProperty('--w', pct(s.clean));
  bar.querySelector<HTMLElement>('.a')!.style.setProperty('--w', pct(s.approx));
  bar.querySelector<HTMLElement>('.d')!.style.setProperty('--w', pct(s.dropped));
  bar.setAttribute('aria-label', `${t('summary.of', { kept, total: s.total, target: info.name })}: ${t('summary.bar', { clean: s.clean, approx: s.approx, dropped: s.dropped })}`);
  renderNotice(s, info.name);
}

/** One quiet line under the tally: nothing to say when every node made it, the consequence when some did not. */
function renderNotice(s: { total: number; approx: number; dropped: number }, target: string) {
  const el = $('notice');
  const view = (filter: NodeFilter) => {
    const b = h('button', { type: 'button', class: 'linkish', text: t('notice.view') });
    b.addEventListener('click', () => {
      state.nodeFilter = filter;
      setTab('nodes', true);
    });
    return b;
  };
  if (!s.total) {
    el.dataset.tone = 'muted';
    el.replaceChildren(h('span', { text: t('notice.none') }));
  } else if (s.dropped) {
    el.dataset.tone = 'warn';
    el.replaceChildren(icon('alert'), h('span', { text: s.approx ? t('notice.both', { d: s.dropped, a: s.approx, target }) : t('notice.dropped', { n: s.dropped, target }) }), view('dropped'));
  } else if (s.approx) {
    el.dataset.tone = 'muted';
    el.replaceChildren(h('span', { text: t('notice.rewritten', { n: s.approx, target }) }), view('approx'));
  } else {
    el.dataset.tone = 'ok';
    el.replaceChildren(icon('check'), h('span', { text: t('notice.ok', { n: s.total }) }));
  }
}

function renderCounts() {
  const r = state.result;
  const cd = $('count-diag');
  cd.textContent = r && r.diagnostics.length ? String(r.diagnostics.length) : '';
  cd.classList.toggle('err', !!r && r.diagnostics.some((d) => d.level === 'error'));
  $('count-nodes').textContent = r ? String(r.nodes.length) : '0';
  const n = activeOps(state.ops).length + (state.extra.filter((s) => s.trim()).length ? 1 : 0);
  const oc = $('ops-count');
  oc.textContent = n ? String(n) : '';
  oc.classList.toggle('on', n > 0);
}

/* code view */
let codeLines: string[] = [];
let codeSyntax: 'yaml' | 'json' | 'ini' | 'text' = 'text';
const hlCache = new Map<number, string>();
let codeList: VirtualList | null = null;

function codeLine(i: number): HTMLElement {
  const el = h('span', { class: 'l' });
  let html = hlCache.get(i);
  if (html === undefined) {
    html = codeSyntax === 'text' ? V.escapeHtml(codeLines[i]) : V.highlight(codeLines[i], codeSyntax);
    if (hlCache.size > 4000) hlCache.clear();
    hlCache.set(i, html);
  }
  el.innerHTML = html || ' ';
  return el;
}

function renderOutput() {
  const r = state.result;
  const err = $('error');
  const wrap = $('code-wrap');
  const empty = $('output-empty');
  err.hidden = !state.error;
  if (state.error) renderError(state.error);
  empty.hidden = !!r || !!state.error;
  if (!empty.hidden) renderEmpty();
  wrap.hidden = !r;
  const code = $('code');
  code.setAttribute('aria-label', t('output.label', { target: targetInfo(state.target).name }));
  if (!r) {
    codeLines = [];
    $('code-inner').textContent = '';
    return;
  }
  const syntax = targetInfo(state.target).syntax;
  codeSyntax = r.output.length > V.HIGHLIGHT_LIMIT ? 'text' : syntax;
  codeLines = r.output.replace(/\n$/, '').split('\n');
  hlCache.clear();
  if (!codeList)
    codeList = new V.VirtualList({
      scroller: code,
      body: $('code-inner'),
      rowHeight: 20,
      threshold: VIRTUAL_LINES,
      render: codeLine,
      spacer: (px) => h('span', { class: 'gap', style: `height:${px}px` }),
      onWindow: (start) => code.style.setProperty('--ln0', String(start)),
    });
  if (codeLines.length <= VIRTUAL_LINES) {
    // One innerHTML write is the fastest way to show a normal-size config.
    codeList.set(0);
    $('code-inner').innerHTML = codeLines.map((l) => `<span class="l">${(codeSyntax === 'text' ? V.escapeHtml(l) : V.highlight(l, codeSyntax)) || ' '}</span>`).join('');
  } else codeList.set(codeLines.length);
}

function renderEmpty() {
  const el = $('output-empty');
  // index.html carries a copy of the English empty state so the page has its final size on first paint.
  if (el.dataset.lang === getLang()) return;
  el.dataset.lang = getLang();
  const btn = (key: Key, ic: string, fn: () => void, primary = false) => {
    const b = h('button', { type: 'button', class: `btn${primary ? ' primary' : ''}` }, icon(ic), h('span', { text: t(key) }));
    b.addEventListener('click', fn);
    return b;
  };
  const title = t('empty.title');
  const parts = title.split(/(?<=[.。，,])\s*/);
  el.replaceChildren(
    h('h3', {}, ...parts.map((p, i) => (i === parts.length - 1 ? h('span', {}, h('em', { text: p })) : h('span', { text: p })))),
    h('p', { text: t('empty.body') }),
    h(
      'div',
      { class: 'empty-actions' },
      btn('empty.paste', 'paste', pasteFromClipboard, true),
      btn('empty.file', 'file', () => $<HTMLInputElement>('file').click()),
      btn('empty.demo', 'spark', loadDemo),
      h('span', { class: 'hint', text: t('empty.drop') }),
    ),
  );
}

function renderError(e: EngineError) {
  const title: Key = e.code === 'parse' || e.code === 'empty' ? 'error.titleParse' : e.code === 'strict' ? 'error.titleStrict' : 'error.titleOther';
  // What happened (title), what to do (hint), then the converter's own words, small, for anyone reporting it.
  const detail = h('p', { class: 'err-detail' }, h('code', { text: e.message || t(`error.${e.code}` as Key, { msg: '' }) }));
  const kids: (Node | null)[] = [h('h3', {}, icon('alert'), t(title))];
  if (e.code === 'parse' || e.code === 'empty') kids.push(h('p', { text: t('error.hintParse') }), detail);
  else kids.push(detail);
  if (e.code === 'strict') {
    const fix = h('button', { type: 'button', class: 'btn small' }, t('error.fixStrict'));
    fix.addEventListener('click', () => setOption('strict', false));
    kids.push(h('div', { class: 'row' }, fix));
  } else {
    const demo = h('button', { type: 'button', class: 'btn small' }, icon('spark'), t('empty.demo'));
    demo.addEventListener('click', loadDemo);
    const clear = h('button', { type: 'button', class: 'btn small ghost' }, icon('x'), t('input.clear'));
    clear.addEventListener('click', () => setInput(''));
    kids.push(h('div', { class: 'row' }, clear, demo));
  }
  $('error').replaceChildren(...kids.filter((k): k is Node => !!k));
}

/* nodes & matrix (lazy) */
async function renderNodes() {
  (await import('./ui/tables')).renderNodes();
}
async function renderMatrix() {
  (await import('./ui/tables')).renderMatrix();
}

async function renderDiagnostics() {
  const { renderReport } = await withStrings(import('./ui/report'));
  renderReport({
    result: state.result,
    removed: state.removed,
    levels: state.diagLevels,
    query: state.diagQuery,
    target: targetInfo(state.target).name,
    onFilter: (levels, query) => {
      state.diagLevels = levels;
      state.diagQuery = query;
      void renderDiagnostics();
    },
  });
}

async function renderCompare() {
  const { renderDiff } = await withStrings(import('./ui/compare'));
  const r = state.result;
  const target = state.target;
  const pinned = state.pinned.get(target);
  renderDiff({
    before: pinned ?? state.baseline.get(target) ?? null,
    after: r && state.resultTarget === target ? r.output : null,
    pinned: pinned !== undefined,
    view: state.diffView,
    target: targetInfo(target).name,
    onPin: () => {
      if (pinned !== undefined) state.pinned.delete(target);
      else if (r) state.pinned.set(target, r.output);
      void renderCompare();
    },
    onView: (v) => {
      state.diffView = v;
      store.set('diffView', v);
      void renderCompare();
    },
    onCount: (n) => ($('count-diff').textContent = n ? String(n) : ''),
  });
}

async function renderShare() {
  const m = await withStrings(import('./ui/share'));
  m.renderShare({ toast, setupLink: await setupLink(), openAutolink: () => void openAutolink() });
}

/* ---------- auto-update link ---------- */
let autolinkMod: typeof import('./ui/autolink') | null = null;
async function openAutolink() {
  autolinkMod = await withStrings(import('./ui/autolink'));
  autolinkMod.openAutolink({
    toast,
    selectTarget,
    onServer: () => {
      if (state.tab === 'share') void renderShare();
      void renderFetchAs();
    },
  });
}

/* ---------- link detection in the input ---------- */
async function renderLinkCard() {
  const card = $('link-card');
  const text = state.input.trim();
  if (!looksLikeSubscriptionUrl(text) || state.extra.length) {
    card.hidden = true;
    return;
  }
  const { parseConverterLink } = await import('./ui/subconv');
  if (state.input.trim() !== text) return;
  const conv = parseConverterLink(text);
  card.hidden = false;
  if (conv) {
    const imp = h('button', { type: 'button', class: 'btn small primary' }, t('input.urlImport'));
    imp.addEventListener('click', () => void importConverterLink(text));
    card.replaceChildren(h('p', { style: 'margin:0', text: t('input.urlConverter', { kind: conv.kind === 'submorph' ? 'submorph' : 'subconverter' }) }), h('div', { class: 'row' }, imp));
  } else {
    const go = h('button', { type: 'button', class: 'btn small primary' }, icon('link'), t('input.urlFetch'));
    go.addEventListener('click', () => {
      $<HTMLInputElement>('url').value = text;
      void fetchUrl(text);
    });
    card.replaceChildren(h('p', { style: 'margin:0', text: t('input.urlDetected') }), h('div', { class: 'row' }, go));
  }
}

async function importConverterLink(text: string) {
  const { parseConverterLink } = await import('./ui/subconv');
  const l = parseConverterLink(text);
  if (!l) return;
  const n = Object.keys(l.ops).length + Object.keys(l.options).length + (l.target ? 1 : 0) + (l.fileName ? 1 : 0);
  state.ops = { ...state.ops, ...l.ops };
  store.set('ops', JSON.stringify(state.ops));
  Object.assign(state.options, l.options);
  store.set('options', JSON.stringify(state.options));
  if (l.fileName) setFileName(l.fileName);
  if (l.target) {
    state.target = l.target;
    store.set('target', l.target);
  }
  state.source = l.sources.join('\n');
  $<HTMLInputElement>('url').value = l.sources[0] ?? '';
  setInput('');
  void renderProcessForm();
  toast(t('input.imported', { n, m: l.sources.length }) + (l.ignored.length ? ` ${t('input.importIgnored', { list: l.ignored.join(', ') })}` : ''));
  if (l.sources[0]) void fetchUrl(l.sources[0]);
}

/* ---------- dock (phones) ---------- */
function renderDock() {
  const r = state.result;
  const dock = $('dock');
  dock.hidden = !r;
  if (!r) return;
  const s = V.summarize(r);
  $('dock-tally').replaceChildren(h('b', { text: `${s.total - s.dropped}/${s.total}` }), ` ${targetInfo(state.target).name}`);
}

/* ---------- processing form ---------- */
async function renderProcessForm() {
  const { renderProcess } = await withStrings(import('./ui/process'));
  renderProcess($('process-form'), {
    ops: state.ops,
    options: state.options,
    specs: state.optionSpecs,
    target: state.target,
    fileName: state.fileName,
    defaultFile: `submorph-${state.target}`,
    protocols: [...new Set((state.result?.nodes ?? []).map((n) => n.protocol))].sort(),
    onOps: (o, now) => {
      state.ops = o;
      store.set('ops', JSON.stringify(o));
      renderCounts();
      scheduleConvert(now ? 0 : 450);
    },
    onOption: (k, v) => setOption(k, v),
    onFileName: setFileName,
    onReset: () => {
      state.ops = { ...DEFAULT_OPS, excludeTypes: [] };
      store.set('ops', JSON.stringify(state.ops));
      void renderProcessForm();
      renderCounts();
      runConvert();
    },
  });
}

/* ---------- tabs ---------- */
function placeInk() {
  const sel = $('tabs').querySelector<HTMLElement>('[aria-selected="true"]');
  const ink = $('tab-ink');
  if (!sel) return;
  ink.style.setProperty('--x', `${sel.offsetLeft + 6}px`);
  ink.style.setProperty('--w', `${sel.offsetWidth - 12}px`);
}

function renderTabs() {
  for (const b of $('tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')) {
    const on = b.dataset.tab === state.tab;
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.getAttribute('aria-controls')!).hidden = !on;
  }
  placeInk();
}

function setTab(tab: Tab, focus = false) {
  state.tab = tab;
  renderTabs();
  if (tab === 'nodes') void renderNodes();
  if (tab === 'diagnostics') void renderDiagnostics();
  if (tab === 'matrix') void renderMatrix();
  if (tab === 'compare') void renderCompare();
  if (tab === 'share') void renderShare();
  if (focus) $(`tab-${tab}`).focus();
}

function setSourceTab(s: 'input' | 'process', focus = false) {
  state.stab = s;
  for (const b of $('source-tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')) {
    const on = b.dataset.stab === s;
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.getAttribute('aria-controls')!).hidden = !on;
    if (on && focus) b.focus();
  }
  if (s === 'process') void renderProcessForm();
}

/* ---------- actions ---------- */
export function selectTarget(id: TargetId) {
  if (id === state.target) return;
  state.target = id;
  store.set('target', id);
  renderRail();
  // some output options apply to one client only
  if (state.stab === 'process') void renderProcessForm();
  runConvert();
}

function setOption(key: string, v: boolean | string) {
  state.options[key] = v;
  store.set('options', JSON.stringify(state.options));
  if (state.stab === 'process') void renderProcessForm();
  runConvert();
}

function setFileName(v: string) {
  state.fileName = v.trim();
  store.set('fileName', state.fileName);
}

function setInput(text: string, reveal = true) {
  const ta = $<HTMLTextAreaElement>('input');
  ta.value = text;
  state.input = text;
  runConvert();
  // On phones the result is below the fold: bring it up once it is ready.
  if (reveal && text && matchMedia('(max-width: 759px)').matches)
    setTimeout(() => $('summary').classList.contains('idle') || $('summary').scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' }), 400);
}

function download(btn?: HTMLElement) {
  const r = state.result;
  if (!r) return;
  const info = targetInfo(state.target);
  const blob = new Blob([r.output], { type: `${info.mime};charset=utf-8` });
  const name = (state.fileName || `submorph-${info.id}`).replace(/\.[a-z0-9]+$/i, '');
  const a = h('a', { href: URL.createObjectURL(blob), download: `${name}.${r.fileExt}` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  if (btn) flashDone(btn, t('output.saved'));
}

async function copyOutput(btn?: HTMLElement) {
  if (!state.result) return;
  if (await copyText(state.result.output)) {
    if (btn) flashDone(btn, t('output.copied'));
    toast(t('output.copied'));
  } else toast(t('copy.failed'));
}

async function pasteFromClipboard() {
  try {
    const text = await navigator.clipboard.readText();
    if (text) setInput(text);
  } catch {
    toast(t('input.pasteDenied').replace('Ctrl', MOD));
    $('input').focus();
  }
}

async function readFile(f: File) {
  if (f.size > MAX_FILE) {
    toast(t('input.fileTooBig', { mb: MAX_FILE / 1024 / 1024 }));
    return;
  }
  setInput(await f.text());
}

const darkMq = matchMedia('(prefers-color-scheme: dark)');
function applyTheme(th: Theme) {
  document.documentElement.dataset.theme = th === 'system' ? (darkMq.matches ? 'dark' : 'light') : th;
  store.set('theme', th);
  for (const b of $('theme').querySelectorAll<HTMLButtonElement>('button')) b.setAttribute('aria-checked', String(b.dataset.themeChoice === th));
}
function cycleTheme() {
  const order: Theme[] = ['system', 'light', 'dark'];
  applyTheme(order[(order.indexOf((store.get('theme') as Theme) ?? 'system') + 1) % 3]);
}
async function toggleLang() {
  const next = getLang() === 'zh' ? 'en' : 'zh';
  await Promise.all([loadLang(next), moreLoaded() ? loadMore(next) : null]);
  setLang(next);
  applyI18n();
  $('output-empty').dataset.lang = '';
  renderAll();
  renderTabs();
  if (state.stab === 'process') void renderProcessForm();
}

async function setupLink(): Promise<string> {
  const { encodeSetup } = await import('./ui/subconv');
  return `${location.origin}${location.pathname}#${encodeSetup({ target: state.target, ops: state.ops, options: state.options })}`;
}

async function loadDemo() {
  setInput((await import('./sample')).SAMPLE_INPUT);
}

async function fetchUrl(url: string) {
  const { isHttpUrl, fetchViaServer, hostOf, ServerLinkError } = await import('./serverClient');
  const msg = $('url-msg');
  msg.replaceChildren();
  delete msg.dataset.tone;
  if (!isHttpUrl(url)) return;
  // The auto-update link is built from what was fetched last.
  state.source = url;
  const btn = $<HTMLButtonElement>('fetch');
  btn.disabled = true;
  btn.textContent = t('input.fetching');
  const server = state.serverInfo && state.server.trim() ? state.serverInfo : null;
  const where = state.server.trim() === state.siteBase ? t('server.site') : t('server.custom', { host: hostOf(state.server) });
  const offerLink = () => {
    if (!server) return;
    const go = h('button', { type: 'button', class: 'btn small' }, icon('link'), t('autolink.open'));
    go.addEventListener('click', () => void openAutolink());
    msg.append(h('p', { class: 'muted', text: t('input.autolinkHint') }), go);
  };
  /** "the server answered HTTP 404" (ours or the provider's) → a sentence a visitor can act on. */
  const upstream = (text: string) => {
    const code = /HTTP (\d{3})/.exec(text)?.[1];
    return code ? t('input.upstream', { code }) : null;
  };
  // Chosen clients need the server: a browser cannot send their User-Agents.
  const { activeClients } = await import('./ui/clients');
  const clients = activeClients(server);
  try {
    let res: Response | null = null;
    try {
      if (clients.length) throw new Error('as a client');
      res = await fetch(url, { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    } catch {
      res = null; // blocked (CORS), unreachable or fetched as a client: the server below
    }
    if (res && !res.ok) {
      // The provider answered, so a server would get the same answer.
      msg.append(h('p', { text: t('input.upstream', { code: res.status }) }));
      return;
    }
    if (res) {
      setInput(await res.text());
      offerLink();
      return;
    }
    throw new Error('blocked');
  } catch {
    let refused = false;
    if (server && (!server.auth || state.token.trim())) {
      try {
        const got = await fetchViaServer(state.server, url, state.token, clients);
        setInput(got.text);
        msg.append(h('p', { text: t('input.viaServer', { where }) }));
        if (got.skipped.length) {
          // a client the provider refused (often a rate limit): the others' answers are used
          msg.append(h('p', { text: t('input.skippedClients', { n: got.skipped.length }) }));
          for (const w of got.skipped) msg.append(h('p', { class: 'muted', text: w }));
        } else msg.dataset.tone = 'ok';
        offerLink();
        return;
      } catch (e) {
        refused = e instanceof ServerLinkError && e.code === 'auth';
        if (!refused) {
          const raw = e instanceof Error ? e.message : String(e);
          const why = e instanceof ServerLinkError && e.code === 'rate' ? t('input.rate', { s: e.retryAfter }) : (upstream(raw) ?? t('input.serverFailed', { where: capital(where), msg: raw }));
          msg.append(h('p', { text: why }));
          return;
        }
      }
    }
    const tokenWall = !!server?.auth || refused;
    const go = h('button', { type: 'button', class: 'btn small' }, icon(tokenWall ? 'lock' : 'link'), t(tokenWall ? 'input.enterToken' : 'input.toServer'));
    go.addEventListener('click', () => void openAutolink());
    msg.append(h('p', { text: t(tokenWall ? 'input.corsToken' : 'input.cors') }), go);
  } finally {
    btn.disabled = false;
    btn.textContent = t('input.fetch');
  }
}

/** "this site's server" → "This site's server" at the start of a sentence (no-op for Chinese). */
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/* ---------- server mode ---------- */
/**
 * Finds this page's own server (same-origin /api/health) and the server the
 * visitor picked for auto-update links, if it is another one.
 */
async function detectOwnServer() {
  // A static copy of the page (no server behind it) answers 404 here; only load the client for a real server.
  const probe = await fetch(new URL('api/health', location.href), { credentials: 'omit', cache: 'no-store' }).catch(() => null);
  const isJson = !!probe?.ok && !!probe.headers.get('content-type')?.includes('json');
  if (!isJson && !state.server.trim()) return;
  const { detectServer, pageBase, loadToken } = await import('./serverClient');
  const info = isJson ? await detectServer() : null;
  if (info) {
    state.siteBase = pageBase();
    state.siteInfo = info;
    $('server-note').hidden = false;
    $('privacy-local').hidden = true;
  }
  const custom = state.server.trim() && state.server.trim() !== state.siteBase ? state.server.trim() : '';
  state.server = custom || state.siteBase;
  state.serverInfo = custom ? await detectServer(custom) : info;
  const saved = state.server ? loadToken(state.server) : { token: '', remember: false };
  state.token = saved.token;
  state.rememberToken = saved.remember;
  if (state.tab === 'share') void renderShare();
  void renderFetchAs();
}

/** The "Fetch as" choice under the URL field, for the server in use. */
async function renderFetchAs() {
  const { renderClientPicker } = await import('./ui/clients');
  const si = state.serverInfo && state.server.trim() ? state.serverInfo : null;
  renderClientPicker($('fetch-as'), si, () => {
    void renderFetchAs();
    autolinkMod?.refreshAutolink();
  });
}

/* ---------- sources (merge) ---------- */
function renderSources() {
  const box = $('sources');
  if (!state.extra.length) {
    box.replaceChildren();
    return;
  }
  box.replaceChildren(
    h('p', { class: 'note', text: t('sources.note') }),
    ...state.extra.map((v, i) => {
      const n = i + 2;
      const ta = h('textarea', { spellcheck: 'false', 'aria-label': t('sources.label', { n }), placeholder: t('sources.placeholder') });
      ta.value = v;
      ta.addEventListener('input', () => {
        state.extra[i] = ta.value;
        renderCounts();
        scheduleConvert();
      });
      const rm = h('button', { type: 'button', class: 'btn ghost small', 'aria-label': t('sources.remove', { n }) }, icon('x'));
      rm.addEventListener('click', () => {
        state.extra.splice(i, 1);
        renderSources();
        renderCounts();
        runConvert();
      });
      return h('div', { class: 'src' }, h('div', { class: 'src-head' }, h('span', { class: 'eyebrow', text: t('sources.label', { n }) }), rm), ta);
    }),
  );
}

/* ---------- palette ---------- */
async function openPalette() {
  const { openCommands } = await withStrings(import('./ui/palette'));
  openCommands($('palette') as HTMLDialogElement, {
    mod: MOD,
    selectTarget,
    copy: () => copyOutput($('copy')),
    download: () => download($('download')),
    paste: pasteFromClipboard,
    file: () => $<HTMLInputElement>('file').click(),
    demo: loadDemo,
    clear: () => setInput(''),
    process: () => setSourceTab('process', true),
    setup: async () => toast((await copyText(await setupLink())) ? t('output.copied') : t('copy.failed')),
    autolink: () => void openAutolink(),
    open: (url) => window.open(url, '_blank', 'noopener'),
    tab: (tb) => setTab(tb, true),
    theme: cycleTheme,
    lang: () => toggleLang(),
    option: (k, v) => setOption(k, v),
  });
}

/* ---------- wiring ---------- */
function wire() {
  const ta = $<HTMLTextAreaElement>('input');
  let metaTimer = 0;
  ta.addEventListener('input', () => {
    state.input = ta.value;
    // Counting lines and bytes of a large input on every key press is wasted work: do it once typing pauses.
    clearTimeout(metaTimer);
    if (ta.value.length > 100_000) metaTimer = window.setTimeout(renderInputMeta, 150);
    else renderInputMeta();
    if (!ta.value.trim()) runConvert();
    else scheduleConvert(ta.value.length > 500_000 ? 450 : DEBOUNCE_MS);
  });
  $('paste').addEventListener('click', pasteFromClipboard);
  $('demo').addEventListener('click', loadDemo);
  $('clear').addEventListener('click', () => {
    setInput('');
    ta.focus();
  });
  $<HTMLInputElement>('file').addEventListener('change', (e) => {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (f) void readFile(f);
    (e.target as HTMLInputElement).value = '';
  });
  $('add-source').addEventListener('click', () => {
    state.extra.push('');
    renderSources();
    ($('sources').querySelector('.src:last-child textarea') as HTMLElement | null)?.focus();
  });

  // Drop anywhere on the page.
  let depth = 0;
  const hasFiles = (e: DragEvent) => [...(e.dataTransfer?.types ?? [])].some((x) => x === 'Files' || x === 'text/plain');
  document.addEventListener('dragenter', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth++;
    document.body.classList.add('dragging');
  });
  document.addEventListener('dragover', (e) => hasFiles(e) && e.preventDefault());
  document.addEventListener('dragleave', () => {
    if (--depth <= 0) {
      depth = 0;
      document.body.classList.remove('dragging');
    }
  });
  document.addEventListener('drop', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    document.body.classList.remove('dragging');
    const f = e.dataTransfer?.files?.[0];
    if (f) void readFile(f);
    else {
      const text = e.dataTransfer?.getData('text/plain');
      if (text) setInput(text);
    }
  });
  // Paste anywhere that is not a field loads the clipboard as input.
  document.addEventListener('paste', (e) => {
    const el = e.target as HTMLElement;
    if (el.closest('input, textarea, select, [contenteditable], dialog')) return;
    const text = e.clipboardData?.getData('text/plain');
    if (text) {
      e.preventDefault();
      setInput(text);
    }
  });

  $('url-form').addEventListener('submit', (e) => {
    e.preventDefault();
    void fetchUrl($<HTMLInputElement>('url').value.trim());
  });

  for (const [id, fn] of [
    ['copy', copyOutput],
    ['dock-copy', copyOutput],
    ['download', download],
    ['dock-download', download],
  ] as const)
    $(id).addEventListener('click', (e) => void fn(e.currentTarget as HTMLElement));

  const allTabs = [...$('tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')];
  for (const b of allTabs) {
    b.addEventListener('click', () => setTab(b.dataset.tab as Tab));
    b.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (e.key === 'Home' || e.key === 'End' || d) {
        e.preventDefault();
        const tabs = allTabs.filter((x) => x.offsetParent !== null);
        const i = tabs.indexOf(b);
        const j = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : (i + d + tabs.length) % tabs.length;
        setTab(tabs[j].dataset.tab as Tab, true);
      }
    });
  }
  const stabs = [...$('source-tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')];
  stabs.forEach((b) => {
    b.addEventListener('click', () => setSourceTab(b.dataset.stab as 'input' | 'process'));
    b.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft' || e.key === 'Home' || e.key === 'End') {
        e.preventDefault();
        setSourceTab(state.stab === 'input' ? 'process' : 'input', true);
      }
    });
  });
  window.addEventListener('resize', placeInk, { passive: true });

  $<HTMLInputElement>('node-search').addEventListener('input', (e) => {
    state.nodeQuery = (e.target as HTMLInputElement).value;
    void renderNodes();
  });
  $<HTMLSelectElement>('node-proto').addEventListener('change', (e) => {
    state.nodeProto = (e.target as HTMLSelectElement).value;
    void renderNodes();
  });

  $('lang').addEventListener('click', () => void toggleLang());
  for (const b of $('theme').querySelectorAll<HTMLButtonElement>('button')) b.addEventListener('click', () => applyTheme(b.dataset.themeChoice as Theme));
  darkMq.addEventListener('change', () => applyTheme((store.get('theme') as Theme) ?? 'system'));
  $('palette-btn').addEventListener('click', () => void openPalette());
  $('autolink-btn').addEventListener('click', () => void openAutolink());

  document.addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const inField = !!(e.target as HTMLElement).closest('input, textarea, select, [contenteditable]');
    if (mod && e.key === 'Enter') {
      e.preventDefault();
      runConvert();
    } else if (mod && (e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      download($('download'));
    } else if (mod && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      void openPalette();
    } else if (e.altKey && !mod && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      const i = UI_TARGETS.findIndex((x) => x.id === state.target);
      const j = (i + (e.key === 'ArrowDown' ? 1 : -1) + UI_TARGETS.length) % UI_TARGETS.length;
      selectTarget(UI_TARGETS[j].id);
      $(`target-${UI_TARGETS[j].id}`).focus();
    } else if (e.altKey && !mod && /^Digit[1-6]$/.test(e.code)) {
      e.preventDefault();
      setTab(TABS[Number(e.code.slice(5)) - 1], true);
    } else if (e.key === '/' && !mod && !e.altKey && !inField) {
      e.preventDefault();
      setTab('nodes');
      $('node-search').focus();
    }
  });
}

async function applySetupFromHash() {
  if (!location.hash.includes('setup=')) return;
  const { decodeSetup } = await import('./ui/subconv');
  const s = decodeSetup(location.hash);
  if (!s) return;
  if (s.target) state.target = s.target;
  if (s.ops) state.ops = { ...DEFAULT_OPS, ...s.ops };
  if (s.options) Object.assign(state.options, s.options);
  store.set('target', state.target);
  store.set('ops', JSON.stringify(state.ops));
  store.set('options', JSON.stringify(state.options));
  history.replaceState(null, '', location.pathname + location.search);
  setTimeout(() => toast(t('setup.applied')), 300);
}

async function boot() {
  await loadLang(initLang());
  applyTheme((store.get('theme') as Theme) ?? 'system');
  await applySetupFromHash();
  applyI18n();
  wire();
  renderTabs();
  renderAll();
  const params = new URLSearchParams(location.search);
  const tab = params.get('tab');
  if (tab && (TABS as string[]).includes(tab)) setTab(tab as Tab);
  if (params.get('process') !== null) setSourceTab('process');
  try {
    const info = await engine.info();
    state.engineKind = info.kind;
    state.engineVersion = info.version;
    state.optionSpecs = info.options;
    const note = $('mock-note');
    note.hidden = info.kind !== 'mock';
    if (info.fallbackReason) {
      note.dataset.i18n = 'privacy.mockFallback';
      note.textContent = t('privacy.mockFallback');
      note.title = info.fallbackReason;
    }
    $('engine-version').textContent = `submorph ${info.version}`;
    if (state.stab === 'process') void renderProcessForm();
  } catch {
    /* the engine failed to start; conversions will report it */
  }
  void detectOwnServer();
  if (params.has('demo')) void loadDemo();
  registerServiceWorker(() => toast(t('offline.ready')));
}

boot();
