/**
 * The auto-update link sheet (lazy-loaded): a /sub link on this site's
 * server — or one the visitor hosts — that clients re-fetch on every update.
 * Copy, short link, QR code, one-tap import, and a test that fetches the
 * link the way a client would. The access token appears only when the
 * chosen server asks for one.
 */
import { TARGETS, type TargetId } from '../engine';
import { t } from '../i18n';
import { encodeQr, qrSvg } from '../qr';
import { importLink } from '../schemes';
import {
  ServerLinkError,
  detectServer,
  hostOf,
  isHttpUrl,
  loadToken,
  normaliseBase,
  redactToken,
  saveToken,
  shortLink,
  splitSources,
  subLink,
  testLink,
} from '../serverClient';
import { effectiveOptions, state, usingSite } from '../state';
import { activeOps } from './ops';
import { $, copyText, h, icon, store } from './dom';
import './autolink.css';

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export const DEPLOY_DOCS = 'https://github.com/Juwan-Hwang/submorph/blob/main/deploy/README.md';

export interface AutolinkProps {
  toast: (msg: string) => void;
  selectTarget: (id: TargetId) => void;
  /** Called after the chosen server or its token changed. */
  onServer: () => void;
}

let props: AutolinkProps;
let built = false;
/** The short link made for a long link, so redraws keep it. */
let short: { long: string; link: string } | null = null;
let checkSeq = 0;
/** A message for the status line that survives the next redraw (toasts sit under the modal). */
let pending: { text: string; state: '' | 'ok' | 'bad' } | null = null;
let checkTimer = 0;

const el = {} as {
  dlg: HTMLDialogElement;
  lead: HTMLParagraphElement;
  serverName: HTMLElement;
  switchBtn: HTMLButtonElement;
  custom: HTMLElement;
  customInput: HTMLInputElement;
  customStatus: HTMLElement;
  tokenBox: HTMLElement;
  token: HTMLInputElement;
  tokenToggle: HTMLButtonElement;
  remember: HTMLInputElement;
  tokenHint: HTMLElement;
  tokenAdmin: HTMLElement;
  tokenInLink: HTMLElement;
  source: HTMLTextAreaElement;
  sourceHint: HTMLElement;
  target: HTMLSelectElement;
  opsNote: HTMLElement;
  out: HTMLElement;
};

/** What a ServerLinkError means for a visitor. */
export function errorText(e: unknown): string {
  if (e instanceof ServerLinkError) {
    if (e.code === 'auth') return t('al.errAuth');
    if (e.code === 'rate') return t('al.errRate', { s: e.retryAfter });
    if (e.code === 'unavailable') return t('al.errShortOff');
  }
  return t('al.errFailed', { msg: e instanceof Error ? e.message : String(e) });
}

function field(label: string, id: string, control: HTMLElement, ...extra: (HTMLElement | null)[]) {
  return h('div', { class: 'field' }, h('label', { for: id, text: label }), control, ...extra);
}

function build() {
  built = true;
  const dlg = $<HTMLDialogElement>('autolink');
  el.dlg = dlg;
  const close = h('button', { type: 'button', class: 'btn ghost small sheet-close' }, icon('x'), h('span', { class: 'sr-only', text: t('al.close') }));
  close.addEventListener('click', () => dlg.close());
  el.lead = h('p', { class: 'sheet-lead' });

  el.serverName = h('b', { id: 'al-server-name' });
  el.switchBtn = h('button', { type: 'button', class: 'btn small' });
  el.switchBtn.addEventListener('click', () => {
    if (usingSite() || !state.siteBase) {
      el.custom.hidden = false;
      el.customInput.focus();
      if (state.siteBase) el.switchBtn.hidden = true;
    } else {
      useServer(state.siteBase);
      el.customInput.value = '';
    }
  });
  el.customInput = h('input', { type: 'url', id: 'al-custom', inputmode: 'url', autocomplete: 'url', spellcheck: 'false', placeholder: 'https://sub.example.com', 'aria-describedby': 'al-custom-status al-custom-hint' });
  el.customInput.addEventListener('input', () => {
    clearTimeout(checkTimer);
    const v = el.customInput.value.trim();
    checkTimer = window.setTimeout(() => (v ? useServer(v) : state.siteBase ? useServer(state.siteBase) : useServer('')), 400);
  });
  el.customStatus = h('span', { id: 'al-custom-status', class: 'al-status', role: 'status' });
  const docs = h('a', { href: DEPLOY_DOCS, target: '_blank', rel: 'noopener', text: t('al.deployDocs') });
  el.custom = h(
    'div',
    { class: 'al-custom' },
    field(t('al.customLabel'), 'al-custom', el.customInput, el.customStatus, h('span', { class: 'hint', id: 'al-custom-hint' }, t('al.customHint'), ' ', docs)),
  );

  el.token = h('input', { type: 'password', id: 'al-token', autocomplete: 'off', spellcheck: 'false', 'aria-describedby': 'al-token-hint al-token-link' });
  el.token.addEventListener('input', () => {
    state.token = el.token.value;
    saveToken(state.server, state.token, el.remember.checked);
    short = null;
    props.onServer();
    draw();
  });
  el.tokenToggle = h('button', { type: 'button', class: 'btn small', 'aria-controls': 'al-token', 'aria-pressed': 'false', text: t('al.show') });
  el.tokenToggle.addEventListener('click', () => {
    const show = el.token.type === 'password';
    el.token.type = show ? 'text' : 'password';
    el.tokenToggle.setAttribute('aria-pressed', String(show));
    el.tokenToggle.textContent = t(show ? 'al.hide' : 'al.show');
  });
  el.remember = h('input', { type: 'checkbox', id: 'al-remember' });
  el.remember.addEventListener('change', () => {
    state.rememberToken = el.remember.checked;
    saveToken(state.server, state.token, el.remember.checked);
  });
  el.tokenHint = h('span', { class: 'hint', id: 'al-token-hint' });
  el.tokenAdmin = h('span', { class: 'hint admin' });
  el.tokenInLink = h('span', { class: 'hint', id: 'al-token-link', text: t('al.tokenInLink') });
  el.tokenBox = h(
    'div',
    { class: 'field al-token' },
    h('label', { for: 'al-token', text: t('al.token') }),
    h('div', { class: 'field-inline' }, el.token, el.tokenToggle),
    h('label', { class: 'check', for: 'al-remember' }, el.remember, h('span', { text: t('al.remember') })),
    el.tokenHint,
    el.tokenInLink,
    el.tokenAdmin,
  );

  el.source = h('textarea', { id: 'al-source', rows: 2, inputmode: 'url', autocomplete: 'off', spellcheck: 'false', placeholder: 'https://…', 'aria-describedby': 'al-source-hint' });
  el.source.addEventListener('input', () => {
    state.source = el.source.value;
    draw();
  });
  el.sourceHint = h('span', { class: 'hint', id: 'al-source-hint' });
  el.target = h('select', { id: 'al-target' });
  for (const ti of TARGETS) el.target.append(h('option', { value: ti.id, text: ti.name }));
  el.target.addEventListener('change', () => props.selectTarget(el.target.value as TargetId));
  el.opsNote = h('p', { class: 'al-note' });
  el.out = h('div', { class: 'al-out', id: 'al-out' });

  dlg.replaceChildren(
    h('div', { class: 'sheet-head' }, h('h2', { id: 'autolink-title', class: 'sheet-title' }, icon('link'), t('al.title')), close),
    h(
      'div',
      { class: 'sheet-body' },
      el.lead,
      h('div', { class: 'al-server' }, h('span', { class: 'muted', text: t('al.server') }), el.serverName, el.switchBtn),
      el.custom,
      el.tokenBox,
      h('div', { class: 'al-grid' }, field(t('al.source'), 'al-source', el.source, el.sourceHint), field(t('al.target'), 'al-target', el.target)),
      el.opsNote,
      el.out,
    ),
  );
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close());
}

/** Switches the link to another server and checks it. */
function useServer(base: string) {
  const v = base.trim();
  state.server = v;
  short = null;
  store.set('server', v && v !== state.siteBase ? v : '');
  if (v && v === state.siteBase) state.serverInfo = state.siteInfo;
  else state.serverInfo = v ? undefined : null;
  loadTokenFor(v);
  draw();
  props.onServer();
  if (!v || v === state.siteBase) return;
  let ok = false;
  try {
    normaliseBase(v);
    ok = isHttpUrl(v);
  } catch {
    ok = false;
  }
  const seq = ++checkSeq;
  if (!ok) {
    state.serverInfo = null;
    draw();
    return;
  }
  void detectServer(v).then((info) => {
    if (seq !== checkSeq || state.server !== v) return;
    state.serverInfo = info;
    draw();
    props.onServer();
  });
}

function loadTokenFor(base: string) {
  const saved = base ? loadToken(base) : { token: '', remember: false };
  state.token = saved.token;
  state.rememberToken = saved.remember;
  el.token.value = saved.token;
  el.remember.checked = saved.remember;
}

function drawServer() {
  const site = usingSite();
  const si = state.serverInfo;
  const custom = !site && !!state.server.trim();
  (el.serverName.parentElement as HTMLElement).hidden = !state.siteBase;
  el.serverName.textContent = site ? `${cap(t('server.site'))} · ${hostOf(state.siteBase)}` : custom ? hostOf(state.server) : '—';
  el.lead.textContent = state.siteBase || custom ? t('al.lead', { where: site ? t('server.site') : t('server.custom', { host: hostOf(state.server) }) }) : t('al.leadNone');
  el.switchBtn.textContent = t(site || !state.siteBase ? 'al.useCustom' : 'al.backToSite');
  el.switchBtn.hidden = !state.siteBase ? true : site ? !el.custom.hidden : false;
  if (!state.siteBase || custom) el.custom.hidden = false;
  if (document.activeElement !== el.customInput && custom) el.customInput.value = state.server;
  el.customStatus.textContent = !custom ? '' : si === undefined ? t('al.checking') : si === null ? t('al.unreachable') : t('al.connected');
  el.customStatus.dataset.state = !custom ? '' : si === undefined ? '' : si ? 'ok' : 'bad';
  const needToken = !!si?.auth;
  el.tokenBox.hidden = !needToken;
  el.tokenHint.textContent = site ? t('al.tokenSiteHint') : t('al.tokenCustomHint');
  el.tokenAdmin.textContent = site ? t('al.tokenAdmin') : '';
  el.tokenAdmin.hidden = !site;
}

function locked(text: string, tone: 'lock' | 'note' | 'bad' = 'lock') {
  el.out.replaceChildren(h('p', { class: `al-msg ${tone}` }, tone === 'lock' ? icon('lock') : null, h('span', { text })));
}

function qrFigure(link: string, client: string): HTMLElement | null {
  try {
    const fig = h('figure', { class: 'qr' });
    const img = h('div', { class: 'qr-img' });
    img.innerHTML = qrSvg(encodeQr(link, 'M'));
    const svg = img.querySelector('svg');
    svg?.setAttribute('role', 'img');
    svg?.setAttribute('aria-label', t('al.qr', { client }));
    fig.append(img, h('figcaption', { text: t('al.qr', { client }) }));
    return fig;
  } catch {
    return null; // too long for a QR code: a short link fixes that
  }
}

function draw() {
  if (!built) return;
  drawServer();
  const si = state.serverInfo;
  const info = TARGETS.find((x) => x.id === state.target)!;
  el.target.value = state.target;
  if (document.activeElement !== el.source && el.source.value !== state.source) el.source.value = state.source;
  el.sourceHint.textContent = t('al.sourceHint', { n: si?.maxUrls ?? 8 });
  el.opsNote.textContent = activeOps(state.ops).length ? t('al.opsNote') : '';
  el.opsNote.hidden = !activeOps(state.ops).length;

  const sources = splitSources(state.source);
  if (!state.server.trim() || si === null) return locked(t('al.lockedNoServer'));
  if (si === undefined) return locked(t('al.checking'), 'note');
  if (!sources.length) {
    const pasted = !!state.input.trim() && !isHttpUrl(state.input.trim().split('\n')[0]);
    return locked(pasted ? t('al.pasted') : t('al.fill'), 'note');
  }
  if (!sources.every(isHttpUrl)) return locked(t('al.badSource'), 'bad');
  if (sources.length > si.maxUrls) return locked(t('al.tooMany', { n: si.maxUrls }), 'bad');
  if (si.auth && !state.token.trim()) return locked(t('al.lockedToken'));

  const token = si.auth ? state.token : '';
  const long = subLink(state.server, state.target, state.source, effectiveOptions(), token, state.fileName);
  const isShort = short?.long === long;
  const link = isShort ? short!.link : long;
  const name = state.fileName.trim().replace(/\.[a-z0-9]{1,5}$/i, '') || 'submorph';

  const status = h('p', { class: 'al-status', role: 'status' });
  const setStatus = (text: string, state_: '' | 'ok' | 'bad') => {
    status.textContent = text;
    status.dataset.state = state_;
  };
  const copyBtn = h('button', { type: 'button', class: 'btn small primary' }, icon('copy'), t('al.copy'));
  copyBtn.addEventListener('click', async () => ((await copyText(link)) ? setStatus(t('output.copied'), 'ok') : setStatus(t('copy.failed'), 'bad')));
  const shortBtn = h('button', { type: 'button', class: 'btn small' }, icon('link'), t('al.short'));
  shortBtn.hidden = !si.shortLinks || isShort;
  shortBtn.addEventListener('click', async () => {
    shortBtn.disabled = true;
    try {
      short = { long, link: await shortLink(state.server, long, token) };
      const copied = await copyText(short.link);
      pending = copied ? { text: t('al.shortMade'), state: 'ok' } : null;
      draw();
    } catch (e) {
      shortBtn.disabled = false;
      setStatus(errorText(e), 'bad');
    }
  });
  const testBtn = h('button', { type: 'button', class: 'btn small' }, icon('check'), t('al.test'));
  testBtn.addEventListener('click', async () => {
    testBtn.disabled = true;
    setStatus(t('al.testing'), '');
    try {
      const r = await testLink(link);
      const parts = [r.nodes === null ? t('al.testOkPlain') : t('al.testOk', { n: r.nodes })];
      if (r.dropped) parts.push(t('al.testDropped', { d: r.dropped, client: info.name }));
      setStatus(parts.join(' '), 'ok');
    } catch (e) {
      setStatus(errorText(e), 'bad');
    } finally {
      testBtn.disabled = false;
    }
  });
  const il = importLink(state.target, link, name);
  const importBtn = il ? h('a', { class: 'btn small', href: il.href, rel: 'noopener' }, icon('arrow'), t('al.import', { client: il.client }), il.unofficial ? h('span', { class: 'tag', text: t('al.unofficial') }) : null) : null;

  const shown = isShort ? link : redactToken(link);
  const fig = qrFigure(link, info.name);
  if (pending) {
    setStatus(pending.text, pending.state);
    pending = null;
  }
  el.out.replaceChildren(
    h(
      'div',
      { class: 'al-result' },
      h(
        'div',
        { class: 'al-main' },
        h('span', { class: 'eyebrow', text: t(isShort ? 'al.shortFor' : 'al.linkFor', { client: info.name }) }),
        h('code', { class: 'al-link', text: shown }),
        h('div', { class: 'row' }, copyBtn, shortBtn, testBtn, importBtn),
        status,
        il ? null : h('p', { class: 'al-note', text: t('al.noScheme', { client: info.name }) }),
      ),
      fig,
    ),
  );
}

/** Opens the sheet. */
export function openAutolink(p: AutolinkProps) {
  props = p;
  if (!built) build();
  if (!state.server.trim() && state.siteBase) {
    state.server = state.siteBase;
    state.serverInfo = state.siteInfo;
  }
  loadTokenFor(state.server);
  el.custom.hidden = usingSite();
  if (!state.source.trim()) {
    const url = (document.getElementById('url') as HTMLInputElement | null)?.value.trim() ?? '';
    const input = state.input.trim();
    state.source = isHttpUrl(url) ? url : splitSources(input).length && splitSources(input).every(isHttpUrl) ? input : '';
  }
  draw();
  if (!el.dlg.open) el.dlg.showModal();
  const first = !state.server.trim() ? el.customInput : !el.tokenBox.hidden && !state.token ? el.token : !state.source.trim() ? el.source : (el.out.querySelector('.btn.primary') as HTMLElement | null);
  first?.focus();
}

/** Redraws after the client, options or subscription changed elsewhere. */
export function refreshAutolink() {
  if (built && el.dlg.open) draw();
}
