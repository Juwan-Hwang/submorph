import './styles.css';
import { EngineError, TARGETS, resolveTarget, type ConvertResult, type Engine, type OptionSpec, type Options, type TargetId } from './engine';
import { highlight, escapeHtml, HIGHLIGHT_LIMIT } from './highlight';
import { getLang, initLang, setLang, t, type Key } from './i18n';
import { encodeQr, qrSvg } from './qr';
import { importLink } from './schemes';
import { ServerLinkError, detectServer, fetchViaServer, isHttpUrl, pageBase, shortLink, subLink, type ServerInfo } from './serverClient';
import { SAMPLE_INPUT, SAMPLE_URL } from './sample';
import { EngineClient } from './workerClient';
import type { MatrixResult } from './workerProtocol';
import { registerServiceWorker } from './sw-register';

const MAX_FILE = 8 * 1024 * 1024;
const DEBOUNCE_MS = 220;

/* ---------- helpers ---------- */
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string | boolean | undefined> = {}, ...kids: (Node | string | null | undefined)[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k === 'class') el.className = String(v);
    else if (k === 'text') el.textContent = String(v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids) if (kid != null) el.append(kid);
  return el;
}
const store = {
  get(k: string): string | null {
    try {
      return localStorage.getItem(`submorph.${k}`);
    } catch {
      return null;
    }
  },
  set(k: string, v: string) {
    try {
      localStorage.setItem(`submorph.${k}`, v);
    } catch {
      /* ignore */
    }
  },
};

type Tab = 'output' | 'nodes' | 'matrix' | 'diagnostics' | 'share';
type Theme = 'system' | 'light' | 'dark';

interface State {
  input: string;
  target: TargetId;
  options: Options;
  optionSpecs: OptionSpec[];
  engineKind: Engine['kind'] | null;
  engineVersion: string;
  result: ConvertResult | null;
  error: EngineError | null;
  matrix: MatrixResult | null;
  busy: boolean;
  tab: Tab;
  nodeQuery: string;
  nodeFilter: 'all' | 'kept' | 'dropped';
  nodeProto: string;
  diagLevels: Set<string>;
  server: string;
  source: string;
  profileName: string;
  /** Health of `server`: undefined = not checked yet, null = none there. */
  serverInfo: ServerInfo | null | undefined;
  /** Whether `server` is the server that serves this page. */
  serverIsSelf: boolean;
  token: string;
}

const state: State = {
  input: '',
  target: resolveTarget(store.get('target') ?? '')?.id ?? 'mihomo',
  options: JSON.parse(store.get('options') ?? '{}') as Options,
  optionSpecs: [],
  engineKind: null,
  engineVersion: '',
  result: null,
  error: null,
  matrix: null,
  busy: false,
  tab: 'output',
  nodeQuery: '',
  nodeFilter: 'all',
  nodeProto: '',
  diagLevels: new Set(['error', 'warning', 'info']),
  server: store.get('server') ?? '',
  source: '',
  profileName: 'submorph',
  serverInfo: undefined,
  serverIsSelf: false,
  token: sessionStorage.getItem('submorph.token') ?? '',
};

const engine = new EngineClient();
const targetInfo = (id: TargetId) => TARGETS.find((x) => x.id === id)!;

/* ---------- toast ---------- */
let toastTimer = 0;
function toast(msg: string) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.classList.remove('show'), 1600);
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = h('textarea', { 'aria-hidden': 'true' });
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
}

/* ---------- conversion ---------- */
let convertSeq = 0;
let debounceTimer = 0;

function effectiveOptions(): Options {
  const o: Options = {};
  for (const s of state.optionSpecs) o[s.key] = state.options[s.key] ?? s.default;
  return o;
}

async function runConvert() {
  clearTimeout(debounceTimer);
  const seq = ++convertSeq;
  if (!state.input.trim()) {
    state.result = null;
    state.error = null;
    state.matrix = null;
    state.busy = false;
    renderAll();
    return;
  }
  state.busy = true;
  renderStatus();
  const req = { input: state.input, target: state.target, options: effectiveOptions() };
  try {
    const r = await engine.convert(req);
    if (seq !== convertSeq) return;
    state.result = r;
    state.error = null;
  } catch (e) {
    if (seq !== convertSeq) return;
    state.result = null;
    state.error = e instanceof EngineError ? e : new EngineError('internal', String(e));
  }
  state.busy = false;
  renderAll();
  try {
    const m = await engine.matrix({ input: req.input, options: req.options });
    if (seq !== convertSeq) return;
    state.matrix = m;
    renderRail();
    if (state.tab === 'matrix') renderMatrix();
  } catch {
    /* ignore */
  }
}

function scheduleConvert() {
  clearTimeout(debounceTimer);
  debounceTimer = window.setTimeout(runConvert, DEBOUNCE_MS);
}

/* ---------- i18n ---------- */
function applyI18n() {
  document.documentElement.lang = getLang() === 'zh' ? 'zh-CN' : 'en';
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n]')) el.textContent = t(el.dataset.i18n as Key);
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n-label]')) el.setAttribute('aria-label', t(el.dataset.i18nLabel as Key));
  for (const el of document.querySelectorAll<HTMLElement>('[data-i18n-title]')) el.title = t(el.dataset.i18nTitle as Key);
  $('lang').textContent = t('lang.toggle');
  $('lang').setAttribute('aria-label', t('lang.label'));
  $<HTMLTextAreaElement>('input').placeholder = t('input.placeholder');
  $<HTMLInputElement>('url').placeholder = t('input.urlPlaceholder');
  $<HTMLInputElement>('server').placeholder = t('share.serverPlaceholder');
  $<HTMLTextAreaElement>('source').placeholder = SAMPLE_URL;
  $<HTMLInputElement>('node-search').placeholder = t('nodes.search');
  const badge = $('server-badge');
  if (badge.dataset.version) badge.textContent = t('server.badge', { version: badge.dataset.version });
  if (document.getElementById('server-status')) renderServerStatus();
}

/* ---------- rendering ---------- */
function renderAll() {
  renderRail();
  renderStatus();
  renderOutput();
  renderNodes();
  renderDiagnostics();
  if (state.tab === 'matrix') renderMatrix();
  if (state.tab === 'share') renderShare();
  $<HTMLElement>('char-count').textContent = state.input ? t('input.chars', { n: state.input.length.toLocaleString() }) : '';
}

function renderRail() {
  const list = $('targets');
  const m = state.matrix;
  const total = m?.rows.length ?? 0;
  if (!list.childElementCount) {
    for (const info of TARGETS) {
      const input = h('input', { type: 'radio', name: 'target', value: info.id, id: `target-${info.id}` });
      input.addEventListener('change', () => selectTarget(info.id));
      list.append(
        h(
          'label',
          { class: 'target', for: `target-${info.id}`, 'data-id': info.id },
          input,
          h('span', { class: 't-name', text: info.name }),
          h('span', { class: 't-count' }),
          h('span', { class: 't-meter', 'aria-hidden': 'true' }, h('i')),
        ),
      );
    }
  }
  for (const lab of list.querySelectorAll<HTMLLabelElement>('.target')) {
    const id = lab.dataset.id as TargetId;
    const ti = m ? m.targets.indexOf(id) : -1;
    const kept = ti >= 0 ? m!.totals[ti] : 0;
    const input = lab.querySelector('input')!;
    input.checked = id === state.target;
    const count = lab.querySelector<HTMLElement>('.t-count')!;
    const meter = lab.querySelector<HTMLElement>('.t-meter i')!;
    lab.classList.remove('partial', 'none');
    if (total > 0) {
      count.textContent = `${kept}/${total}`;
      count.setAttribute('aria-label', t('rail.kept', { kept, total }));
      lab.title = t('rail.kept', { kept, total });
      meter.style.setProperty('--kept', `${(kept / total) * 100}%`);
      if (kept === 0) lab.classList.add('none');
      else if (kept < total) lab.classList.add('partial');
    } else {
      count.textContent = '';
      count.removeAttribute('aria-label');
      lab.removeAttribute('title');
      meter.style.setProperty('--kept', '0%');
    }
  }
}

function renderStatus() {
  const r = state.result;
  const badge = $('source-badge');
  const fmt = r?.sourceFormat;
  badge.classList.toggle('on', !!fmt);
  badge.replaceChildren(fmt ? h('span', {}, `${t('source.detected')} `, h('b', { text: t(`source.${fmt}` as Key) })) : t('source.none'));
  $('ms').textContent = r ? t('output.ms', { ms: r.ms < 10 ? r.ms.toFixed(2) : r.ms.toFixed(1) }) : '';
  $('ms').parentElement!.classList.toggle('busy', state.busy);
  const info = targetInfo(state.target);
  const dl = $<HTMLButtonElement>('download');
  dl.textContent = t('output.download', { ext: r?.fileExt ?? info.fileExt });
  dl.disabled = !r;
  $<HTMLButtonElement>('copy').disabled = !r;
}

function renderOutput() {
  const r = state.result;
  const err = $('error');
  const code = $('code');
  const inner = $('code-inner');
  const empty = $('output-empty');
  err.hidden = !state.error;
  if (state.error) err.textContent = t(`error.${state.error.code}` as Key, { msg: state.error.message });
  empty.hidden = !!r || !!state.error;
  code.hidden = !r;
  code.setAttribute('aria-label', t('output.label', { target: targetInfo(state.target).name }));
  if (!r) {
    inner.textContent = '';
    return;
  }
  const syntax = targetInfo(state.target).syntax;
  const plain = syntax === 'text' || r.output.length > HIGHLIGHT_LIMIT;
  code.classList.toggle('plain', plain);
  if (plain) inner.innerHTML = escapeHtml(r.output);
  else {
    const html = highlight(r.output.replace(/\n$/, ''), syntax);
    inner.innerHTML = html
      .split('\n')
      .map((l) => `<span class="l">${l}</span>`)
      .join('');
  }
  const errs = r.diagnostics.filter((d) => d.level === 'error').length;
  const cd = $('count-diag');
  cd.textContent = r.diagnostics.length ? String(r.diagnostics.length) : '';
  cd.classList.toggle('err', errs > 0);
  $('count-nodes').textContent = String(r.nodes.length);
}

function nodeReason(name: string): string | undefined {
  return state.result?.diagnostics.find((d) => d.node === name && d.level === 'error')?.message;
}

function renderNodes() {
  const r = state.result;
  const nodes = r?.nodes ?? [];
  const protoSel = $<HTMLSelectElement>('node-proto');
  const protos = [...new Set(nodes.map((n) => n.protocol))].sort();
  if (state.nodeProto && !protos.includes(state.nodeProto)) state.nodeProto = '';
  protoSel.replaceChildren(h('option', { value: '', text: t('nodes.anyProtocol') }), ...protos.map((p) => h('option', { value: p, text: p })));
  protoSel.value = state.nodeProto;
  for (const b of $('node-filter').querySelectorAll<HTMLButtonElement>('button')) b.setAttribute('aria-checked', String(b.dataset.filter === state.nodeFilter));
  const q = state.nodeQuery.trim().toLowerCase();
  const shown = nodes.filter(
    (n) =>
      (state.nodeFilter === 'all' || (state.nodeFilter === 'kept') === n.keptByTarget) &&
      (!state.nodeProto || n.protocol === state.nodeProto) &&
      (!q || n.name.toLowerCase().includes(q) || (n.server ?? '').toLowerCase().includes(q) || n.protocol.includes(q)),
  );
  $('node-count').textContent = nodes.length ? t('nodes.count', { shown: shown.length, total: nodes.length }) : '';
  const tbody = $('node-rows');
  if (!shown.length) {
    tbody.replaceChildren(h('tr', {}, h('td', { colspan: '4', class: 'muted', text: t('nodes.none') })));
    return;
  }
  tbody.replaceChildren(
    ...shown.map((n) => {
      const reason = n.keptByTarget ? undefined : nodeReason(n.name);
      return h(
        'tr',
        {},
        h('td', { title: n.name, text: n.name }),
        h('td', {}, h('span', { class: 'proto', text: n.protocol })),
        h('td', { class: 'mono', text: n.server ? `${n.server}${n.port ? ':' + n.port : ''}` : '—' }),
        h(
          'td',
          {},
          h('span', { class: `pill ${n.keptByTarget ? 'ok' : 'err'}`, text: t(n.keptByTarget ? 'nodes.kept' : 'nodes.dropped') }),
          reason ? h('span', { class: 'reason', text: reason.replace(/^dropped:\s*/, '') }) : null,
        ),
      );
    }),
  );
}

function renderMatrix() {
  const table = $('matrix');
  const m = state.matrix;
  if (!m || !m.rows.length) {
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
  const body = m.rows.map((row) =>
    h(
      'tr',
      {},
      h('th', { scope: 'row', title: `${row.name} · ${row.protocol}`, text: row.name }),
      ...row.cells.map((c, i) =>
        h(
          'td',
          { class: i === cur ? 'cur' : undefined },
          c
            ? h('span', { class: 'cell no', tabindex: '0', title: c.replace(/^dropped:\s*/, ''), 'aria-label': c.replace(/^dropped:\s*/, ''), text: '✕' })
            : h('span', { class: 'cell ok', 'aria-label': t('matrix.keptCell'), text: '✓' }),
        ),
      ),
    ),
  );
  const foot = h(
    'tr',
    {},
    h('th', { scope: 'row', text: t('matrix.total') }),
    ...m.totals.map((n, i) => h('td', { class: i === cur ? 'cur' : undefined, text: `${n}/${m.rows.length}` })),
  );
  table.replaceChildren(h('caption', { id: 'matrix-caption', text: t('matrix.caption') }), h('thead', {}, head), h('tbody', {}, ...body), h('tfoot', {}, foot));
}

function renderDiagnostics() {
  const diags = state.result?.diagnostics ?? [];
  const bar = $('diag-filter');
  const levels = ['error', 'warning', 'info'] as const;
  bar.replaceChildren(
    ...levels.map((lv) => {
      const n = diags.filter((d) => d.level === lv).length;
      const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(state.diagLevels.has(lv)) }, `${t(`diag.${lv}`)} `, h('span', { class: 'count', text: String(n) }));
      b.addEventListener('click', () => {
        if (state.diagLevels.has(lv)) state.diagLevels.delete(lv);
        else state.diagLevels.add(lv);
        renderDiagnostics();
      });
      return b;
    }),
  );
  const list = $('diag-list');
  const shown = diags.filter((d) => state.diagLevels.has(d.level));
  if (!diags.length) {
    list.replaceChildren(h('li', { class: 'empty', text: state.result ? t('diag.none') : t('output.empty') }));
    return;
  }
  list.replaceChildren(
    ...shown.map((d) =>
      h(
        'li',
        { class: `diag ${d.level}` },
        h('span', { class: 'lv', text: t(`diag.${d.level}`) }),
        h('span', { class: 'loc', text: [d.location, d.field && `· ${d.field}`].filter(Boolean).join(' ') || '—' }),
        h('span', { class: 'msg', text: d.message }),
      ),
    ),
  );
}

function renderServerStatus() {
  const el = $('server-status');
  const si = state.serverInfo;
  const needToken = !!si?.auth;
  for (const id of ['server-token', 'server-token-label', 'server-token-hint']) $(id).hidden = !needToken;
  if (!state.server.trim()) {
    el.dataset.state = 'none';
    el.textContent = t('share.static');
    return;
  }
  if (si === undefined) {
    el.dataset.state = 'none';
    el.textContent = t('share.checking');
    return;
  }
  if (si === null) {
    el.dataset.state = 'bad';
    el.textContent = t('share.unreachable');
    return;
  }
  el.dataset.state = 'ok';
  const parts = [t(state.serverIsSelf ? 'share.connectedSelf' : 'share.connectedRemote', { version: si.version })];
  if (si.auth) parts.push(t('share.authNeeded'));
  if (!si.shortLinks) parts.push(t('share.shortOff'));
  el.textContent = parts.join(' ');
}

let healthTimer = 0;
let healthSeq = 0;
/** Re-checks `state.server` (debounced) and re-renders the share tab. */
function checkServer(delay = 400) {
  clearTimeout(healthTimer);
  const base = state.server.trim();
  state.serverInfo = undefined;
  renderServerStatus();
  if (!base || !isHttpUrl(base)) {
    if (base) state.serverInfo = null;
    renderServerStatus();
    return;
  }
  const seq = ++healthSeq;
  healthTimer = window.setTimeout(async () => {
    const info = await detectServer(base);
    if (seq !== healthSeq) return;
    state.serverInfo = info;
    renderServerStatus();
    if (state.tab === 'share') renderShare();
  }, delay);
}

function renderShare() {
  const out = $('share-out');
  const fig = $('qr-fig');
  const imports = $('imports');
  const info = targetInfo(state.target);
  out.replaceChildren();
  imports.replaceChildren();
  fig.hidden = true;
  renderServerStatus();
  if (!state.server.trim() || !state.source.trim()) {
    out.append(h('p', { class: 'note', text: t('share.fill') }));
    return;
  }
  let link: string;
  try {
    link = subLink(state.server, state.target, state.source, effectiveOptions(), state.serverInfo?.auth ? state.token : '');
  } catch (e) {
    const code = e instanceof ServerLinkError ? e.code : 'bad-base';
    out.append(h('p', { class: 'bad', role: 'alert', text: t(code === 'bad-source' ? 'share.bad-source' : 'share.bad-base') }));
    return;
  }
  const copyBtn = h('button', { type: 'button', class: 'btn small primary', text: t('share.copyLink') });
  copyBtn.addEventListener('click', async () => toast((await copyText(link)) ? t('output.copied') : link));
  const shortBtn = h('button', { type: 'button', class: 'btn small', text: t('share.short') });
  shortBtn.hidden = state.serverInfo !== undefined && !state.serverInfo?.shortLinks;
  const linkCode = h('code', { text: link });
  shortBtn.addEventListener('click', async () => {
    shortBtn.disabled = true;
    try {
      const s = await shortLink(state.server, link, state.token);
      linkCode.textContent = s;
      link = s;
      toast((await copyText(s)) ? t('output.copied') : s);
      try {
        $('qr').innerHTML = qrSvg(encodeQr(s, 'M'));
        $('qr').querySelector('svg')?.setAttribute('aria-label', t('share.qr', { target: info.name }));
      } catch {
        /* keep the old code */
      }
    } catch (e) {
      const code = e instanceof ServerLinkError ? e.code : 'failed';
      toast(
        code === 'unavailable'
          ? t('share.shortUnavailable')
          : code === 'auth'
            ? t('share.shortAuth')
            : t('share.shortFailed', { msg: e instanceof Error ? e.message : String(e) }),
      );
    } finally {
      shortBtn.disabled = false;
    }
  });
  out.append(h('label', { class: 'note', text: t('share.link', { target: info.name }) }), linkCode, h('div', { class: 'row' }, copyBtn, shortBtn));
  try {
    $('qr').innerHTML = qrSvg(encodeQr(link, 'M'));
    $('qr').querySelector('svg')?.setAttribute('aria-label', t('share.qr', { target: info.name }));
    $('qr-cap').textContent = t('share.qr', { target: info.name });
    fig.hidden = false;
  } catch {
    /* too long for a QR code */
  }
  const name = state.profileName.trim() || 'submorph';
  const buttons = TARGETS.map((ti) => {
    const url = subLink(state.server, ti.id, state.source, effectiveOptions(), state.serverInfo?.auth ? state.token : '');
    const il = importLink(ti.id, url, name);
    if (!il) return null;
    return h(
      'a',
      { class: `btn small${ti.id === state.target ? ' cur' : ''}`, href: il.href, rel: 'noopener' },
      t('share.importIn', { client: il.client }),
      il.unofficial ? h('span', { class: 'tag', text: t('share.unofficial') }) : null,
    );
  }).filter((x): x is HTMLAnchorElement => !!x);
  imports.append(h('h4', { class: 'eyebrow small', text: t('share.import') }), h('div', { class: 'imports' }, ...buttons));
  if (!importLink(state.target, link, name)) imports.append(h('p', { class: 'note muted small', text: t('share.noScheme', { target: info.name }) }));
}

function renderOptions() {
  const list = $('options-list');
  const lang = getLang();
  list.replaceChildren(
    ...state.optionSpecs
      .filter((s) => s.type !== 'map')
      .map((s) => {
        const id = `opt-${s.key}`;
        const val = state.options[s.key] ?? s.default;
        let control: HTMLElement;
        if (s.type === 'bool') {
          const c = h('input', { type: 'checkbox', role: 'switch', class: 'switch', id, 'aria-describedby': s.help ? `${id}-help` : undefined });
          c.checked = val === true;
          c.addEventListener('change', () => setOption(s.key, c.checked));
          control = c;
        } else if (s.type === 'enum') {
          const c = h('select', { id }, ...(s.choices ?? []).map((ch) => h('option', { value: ch, text: ch })));
          c.value = String(val);
          c.addEventListener('change', () => setOption(s.key, c.value));
          control = c;
        } else {
          const c = h('input', { type: 'text', id });
          c.value = String(val);
          c.addEventListener('change', () => setOption(s.key, c.value));
          control = c;
        }
        return h(
          'div',
          { class: 'opt' },
          control,
          h('label', { for: id, text: s.label[lang] }),
          s.help ? h('span', { class: 'help', id: `${id}-help`, text: s.help[lang] }) : null,
        );
      }),
  );
}

function renderTabs() {
  for (const b of $('tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')) {
    const on = b.dataset.tab === state.tab;
    b.setAttribute('aria-selected', String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.getAttribute('aria-controls')!).hidden = !on;
  }
}

/* ---------- actions ---------- */
function selectTarget(id: TargetId) {
  state.target = id;
  store.set('target', id);
  runConvert();
  if (state.tab === 'share') renderShare();
}

function setOption(key: string, v: boolean | string) {
  state.options[key] = v;
  store.set('options', JSON.stringify(state.options));
  runConvert();
}

function setTab(tab: Tab, focus = false) {
  state.tab = tab;
  renderTabs();
  if (tab === 'matrix') renderMatrix();
  if (tab === 'share') renderShare();
  if (focus) $(`tab-${tab}`).focus();
}

function setInput(text: string) {
  const ta = $<HTMLTextAreaElement>('input');
  ta.value = text;
  state.input = text;
  runConvert();
}

function download() {
  const r = state.result;
  if (!r) return;
  const info = targetInfo(state.target);
  const blob = new Blob([r.output], { type: `${info.mime};charset=utf-8` });
  const a = h('a', { href: URL.createObjectURL(blob), download: `submorph-${info.id}.${r.fileExt}` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function readFile(f: File) {
  if (f.size > MAX_FILE) {
    toast(t('input.fileTooBig', { mb: MAX_FILE / 1024 / 1024 }));
    return;
  }
  setInput(await f.text());
}

function applyTheme(th: Theme) {
  if (th === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = th;
  store.set('theme', th);
  for (const b of $('theme').querySelectorAll<HTMLButtonElement>('button')) b.setAttribute('aria-checked', String(b.dataset.themeChoice === th));
}

async function fetchUrl(url: string) {
  const msg = $('url-msg');
  msg.replaceChildren();
  delete msg.dataset.tone;
  if (!isHttpUrl(url)) return;
  const btn = $<HTMLButtonElement>('fetch');
  btn.disabled = true;
  btn.textContent = t('input.fetching');
  try {
    const res = await fetch(url, { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    if (!res.ok) throw new Error(String(res.status));
    setInput(await res.text());
  } catch {
    if (state.serverInfo && state.server.trim()) {
      try {
        setInput(await fetchViaServer(state.server, url, state.token));
        msg.append(h('p', { style: 'margin:0', text: t('input.viaServer') }));
        msg.dataset.tone = 'ok';
        return;
      } catch (e) {
        msg.append(h('p', { style: 'margin:0', text: t('input.serverFailed', { msg: e instanceof Error ? e.message : String(e) }) }));
        return;
      }
    }
    const go = h('button', { type: 'button', class: 'btn small', text: t('input.toServer') });
    go.addEventListener('click', () => {
      state.source = url;
      $<HTMLTextAreaElement>('source').value = url;
      setTab('share');
      $(state.server ? 'source' : 'server').focus();
    });
    msg.append(h('p', { style: 'margin:0', text: t('input.cors') }), go);
  } finally {
    btn.disabled = false;
    btn.textContent = t('input.fetch');
  }
}

/* ---------- wiring ---------- */
function wire() {
  const ta = $<HTMLTextAreaElement>('input');
  ta.addEventListener('input', () => {
    state.input = ta.value;
    $<HTMLElement>('char-count').textContent = state.input ? t('input.chars', { n: state.input.length.toLocaleString() }) : '';
    scheduleConvert();
  });
  $('demo').addEventListener('click', () => setInput(SAMPLE_INPUT));
  $('clear').addEventListener('click', () => {
    setInput('');
    ta.focus();
  });
  $<HTMLInputElement>('file').addEventListener('change', (e) => {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (f) readFile(f);
    (e.target as HTMLInputElement).value = '';
  });
  const drop = $('drop');
  let depth = 0;
  drop.addEventListener('dragenter', (e) => {
    e.preventDefault();
    depth++;
    drop.classList.add('dragging');
  });
  drop.addEventListener('dragover', (e) => e.preventDefault());
  drop.addEventListener('dragleave', () => {
    if (--depth <= 0) drop.classList.remove('dragging');
  });
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    depth = 0;
    drop.classList.remove('dragging');
    const f = e.dataTransfer?.files?.[0];
    if (f) readFile(f);
    else {
      const text = e.dataTransfer?.getData('text/plain');
      if (text) setInput(text);
    }
  });
  $('url-form').addEventListener('submit', (e) => {
    e.preventDefault();
    fetchUrl($<HTMLInputElement>('url').value.trim());
  });

  $('copy').addEventListener('click', async () => {
    if (state.result && (await copyText(state.result.output))) toast(t('output.copied'));
  });
  $('download').addEventListener('click', download);

  const tabs = [...$('tabs').querySelectorAll<HTMLButtonElement>('[role=tab]')];
  tabs.forEach((b, i) => {
    b.addEventListener('click', () => setTab(b.dataset.tab as Tab));
    b.addEventListener('keydown', (e) => {
      const d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
      if (e.key === 'Home' || e.key === 'End' || d) {
        e.preventDefault();
        const j = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : (i + d + tabs.length) % tabs.length;
        setTab(tabs[j].dataset.tab as Tab, true);
      }
    });
  });

  $<HTMLInputElement>('node-search').addEventListener('input', (e) => {
    state.nodeQuery = (e.target as HTMLInputElement).value;
    renderNodes();
  });
  for (const b of $('node-filter').querySelectorAll<HTMLButtonElement>('button'))
    b.addEventListener('click', () => {
      state.nodeFilter = b.dataset.filter as State['nodeFilter'];
      renderNodes();
    });
  $<HTMLSelectElement>('node-proto').addEventListener('change', (e) => {
    state.nodeProto = (e.target as HTMLSelectElement).value;
    renderNodes();
  });

  const server = $<HTMLInputElement>('server');
  const source = $<HTMLTextAreaElement>('source');
  const pname = $<HTMLInputElement>('profile-name');
  const token = $<HTMLInputElement>('server-token');
  server.value = state.server;
  pname.value = state.profileName;
  token.value = state.token;
  server.addEventListener('input', () => {
    state.server = server.value;
    state.serverIsSelf = false;
    store.set('server', server.value.trim());
    checkServer();
    renderShare();
  });
  token.addEventListener('input', () => {
    state.token = token.value;
    sessionStorage.setItem('submorph.token', token.value);
    renderShare();
  });
  source.addEventListener('input', () => {
    state.source = source.value;
    renderShare();
  });
  pname.addEventListener('input', () => {
    state.profileName = pname.value;
    renderShare();
  });

  $('lang').addEventListener('click', () => {
    setLang(getLang() === 'zh' ? 'en' : 'zh');
    applyI18n();
    renderOptions();
    renderAll();
    renderTabs();
  });
  for (const b of $('theme').querySelectorAll<HTMLButtonElement>('button')) b.addEventListener('click', () => applyTheme(b.dataset.themeChoice as Theme));

  document.addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key === 'Enter') {
      e.preventDefault();
      runConvert();
    } else if (mod && (e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      download();
    } else if (e.key === '/' && !mod && !e.altKey) {
      const el = e.target as HTMLElement;
      if (el.closest('input, textarea, select, [contenteditable]')) return;
      e.preventDefault();
      setTab('nodes');
      $('node-search').focus();
    }
  });
}

/** Is this page served by `submorph serve`? Then server mode is on by default. */
async function detectOwnServer() {
  const base = pageBase();
  const info = await detectServer(base);
  if (info) {
    const badge = $('server-badge');
    badge.dataset.version = info.version;
    badge.textContent = t('server.badge', { version: info.version });
    badge.hidden = false;
    $('server-note').hidden = false;
    if (!state.server.trim() || state.server.trim() === base) {
      state.server = base;
      $<HTMLInputElement>('server').value = base;
      state.serverIsSelf = true;
      state.serverInfo = info;
      renderServerStatus();
      if (state.tab === 'share') renderShare();
      return;
    }
  }
  if (state.server.trim()) checkServer(0);
  else renderServerStatus();
}

async function boot() {
  initLang();
  applyTheme((store.get('theme') as Theme) ?? 'system');
  applyI18n();
  wire();
  renderTabs();
  renderAll();
  try {
    const info = await engine.info();
    state.engineKind = info.kind;
    state.engineVersion = info.version;
    state.optionSpecs = info.options;
    const badge = $('engine-badge');
    badge.hidden = false;
    badge.dataset.kind = info.kind;
    badge.dataset.i18n = `engine.${info.kind}`;
    badge.textContent = t(`engine.${info.kind}` as Key);
    const note = $('mock-note');
    note.hidden = info.kind !== 'mock';
    if (info.fallbackReason) {
      note.dataset.i18n = 'privacy.mockFallback';
      note.textContent = t('privacy.mockFallback');
      note.title = info.fallbackReason;
    }
    $('engine-version').textContent = `submorph ${info.version}`;
    renderOptions();
  } catch {
    /* engine failed to start; conversions will report it */
  }
  void detectOwnServer();
  const params = new URLSearchParams(location.search);
  if (params.has('demo')) setInput(SAMPLE_INPUT);
  const tab = params.get('tab');
  if (tab && ['output', 'nodes', 'matrix', 'diagnostics', 'share'].includes(tab)) setTab(tab as Tab);
  registerServiceWorker(() => toast(t('offline.ready')));
}

boot();
