/**
 * The auto-update link sheet (lazy-loaded): a /sub link on this site's
 * server — or one the visitor hosts — that clients re-fetch on every update.
 * Copy, short link, QR code, one-tap import, and a test that fetches the
 * link the way a client would. The access token appears only when the
 * chosen server asks for one.
 */
import { TARGETS, UI_TARGETS, type TargetId } from '../engine';
import { getLang, t } from '../i18n';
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
import { activeClients, renderClientPicker } from './clients';
import { $, copyText, h, icon, store } from './dom';
import './autolink.css';

export const DEPLOY_DOCS = 'https://github.com/Juwan-Hwang/submorph/blob/main/deploy/README.md';

/** A small monogram per client, standing in for its icon. */
const MARKS: Record<TargetId, [string, string]> = {
  mihomo: ['M', '#4f46e5'],
  'sing-box': ['S', '#0f766e'],
  xray: ['X', '#1e3a8a'],
  stash: ['St', '#b45309'],
  clash: ['C', '#1d4ed8'],
  surge: ['Su', '#be123c'],
  surfboard: ['Sf', '#0369a1'],
  quantumultx: ['QX', '#6d28d9'],
  loon: ['L', '#15803d'],
  shadowrocket: ['SR', '#c2410c'],
  egern: ['E', '#0e7490'],
  v2ray: ['V', '#334155'],
  uri: ['U', '#57534e'],
};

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
const narrow = typeof matchMedia === 'function' ? matchMedia('(max-width: 759px)') : null;

const el = {} as {
  dlg: HTMLDialogElement;
  top: HTMLElement;
  foot: HTMLElement;
  via: HTMLElement;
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
  source: HTMLTextAreaElement;
  pasteBtn: HTMLButtonElement;
  clearBtn: HTMLButtonElement;
  under: HTMLElement;
  target: HTMLButtonElement;
  targetMark: HTMLElement;
  targetName: HTMLElement;
  menu: HTMLElement;
  opsNote: HTMLElement;
  fetchAs: HTMLElement;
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

/** Clients with an official icon in public/clients/ (sources in public/clients/SOURCES.md). */
const LOGOS = new Set<TargetId>(['mihomo', 'sing-box', 'stash', 'clash', 'surge', 'surfboard', 'quantumultx', 'loon', 'shadowrocket', 'egern', 'v2ray']);

function mark(id: TargetId) {
  const [txt, bg] = MARKS[id];
  if (LOGOS.has(id)) {
    const m = h('span', { class: 'al-mark al-logo', 'aria-hidden': 'true' });
    // The monogram shows until the icon has loaded, and stays if it fails.
    m.style.background = bg;
    m.textContent = txt;
    const img = new Image(26, 26);
    img.alt = '';
    img.decoding = 'async';
    img.onload = () => {
      m.style.background = '';
      m.replaceChildren(img);
    };
    img.src = new URL(`clients/${id}.png`, document.baseURI).href;
    return m;
  }
  const m = h('span', { class: 'al-mark', 'aria-hidden': 'true', text: txt });
  m.style.background = bg;
  return m;
}

/* ---------- subscription field ---------- */

/** Grows the subscription box to its lines, one line by default. */
function grow() {
  const s = el.source;
  s.style.height = '';
  if (s.value.includes('\n')) s.style.height = `${s.scrollHeight + 2}px`;
}

function setSource(v: string) {
  el.source.value = v;
  state.source = v;
  grow();
  draw();
}

function buildSource() {
  el.source = h('textarea', {
    id: 'al-source',
    rows: 1,
    wrap: 'off',
    inputmode: 'url',
    autocomplete: 'off',
    spellcheck: 'false',
    placeholder: 'https://…',
    'aria-describedby': 'al-under',
  });
  el.source.addEventListener('input', () => {
    state.source = el.source.value;
    grow();
    draw();
  });
  el.pasteBtn = h('button', { type: 'button', class: 'al-in-btn' }, icon('paste'), h('span', { text: t('input.paste') }));
  el.pasteBtn.addEventListener('click', async () => {
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (text) setSource(text);
    } catch {
      /* no clipboard access: the box takes a normal paste */
    }
    el.source.focus();
  });
  el.clearBtn = h('button', { type: 'button', class: 'al-in-btn icon-only', 'aria-label': t('input.clear') }, icon('x'));
  el.clearBtn.addEventListener('click', () => {
    setSource('');
    el.source.focus();
  });
  el.under = h('div', { class: 'al-under', id: 'al-under' });
  return h(
    'div',
    { class: 'field al-source' },
    h('label', { for: 'al-source', text: t('al.source') }),
    h('div', { class: 'al-input' }, icon('link', 'i al-in-icon'), el.source, el.pasteBtn, el.clearBtn),
    el.under,
  );
}

function drawSource(max: number) {
  if (document.activeElement !== el.source && el.source.value !== state.source) {
    el.source.value = state.source;
    grow();
  }
  const has = !!el.source.value.trim();
  el.pasteBtn.hidden = has;
  el.clearBtn.hidden = !has;
  const sources = splitSources(state.source);
  const pasted = !sources.length && !!state.input.trim() && !isHttpUrl(state.input.trim().split('\n')[0]);
  if (pasted) {
    el.under.replaceChildren(h('span', { class: 'al-inline-note' }, icon('alert'), h('span', { text: t('al.pasted') })));
    return;
  }
  const kids: HTMLElement[] = [];
  if (sources.length && sources.every(isHttpUrl) && sources.length < max && !/\n\s*$/.test(el.source.value)) {
    const add = h('button', { type: 'button', class: 'al-text-btn' }, icon('plus'), h('span', { text: t('al.add') }));
    add.addEventListener('click', () => {
      setSource(el.source.value.replace(/\s+$/, '') + '\n');
      el.source.focus();
      el.source.setSelectionRange(el.source.value.length, el.source.value.length);
    });
    kids.push(add);
  }
  if (sources.length > 1) kids.push(h('span', { class: 'al-merge', text: t('al.merge', { k: sources.length, n: max }) }));
  el.under.replaceChildren(...kids);
}

/* ---------- client chooser ---------- */

const popover = () => typeof (el.menu as HTMLElement & { showPopover?: unknown }).showPopover === 'function';
const menuOpen = () => el.target.getAttribute('aria-expanded') === 'true';
const options = () => [...el.menu.querySelectorAll<HTMLElement>('[role=option]')];

function activate(i: number) {
  const opts = options();
  const j = Math.max(0, Math.min(opts.length - 1, i));
  opts.forEach((o, k) => o.classList.toggle('active', k === j));
  el.menu.setAttribute('aria-activedescendant', opts[j].id);
  opts[j].scrollIntoView({ block: 'nearest' });
}

function placeMenu() {
  const r = el.target.getBoundingClientRect();
  const w = Math.min(Math.max(r.width, 320), window.innerWidth - 16);
  const left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8));
  el.menu.style.width = `${w}px`;
  el.menu.style.left = `${left}px`;
  const hgt = el.menu.offsetHeight;
  const below = r.bottom + 6;
  el.menu.style.top = `${below + hgt > window.innerHeight - 8 && r.top - 6 - hgt > 8 ? r.top - 6 - hgt : below}px`;
}

function openMenu() {
  if (menuOpen()) return;
  el.target.setAttribute('aria-expanded', 'true');
  if (popover()) el.menu.showPopover();
  else el.menu.hidden = false;
  placeMenu();
  activate(UI_TARGETS.findIndex((x) => x.id === state.target));
  el.menu.focus();
}

function closeMenu(refocus = true) {
  if (!menuOpen()) return;
  el.target.setAttribute('aria-expanded', 'false');
  if (popover()) {
    if (el.menu.matches(':popover-open')) el.menu.hidePopover();
  } else el.menu.hidden = true;
  if (refocus) el.target.focus();
}

function choose(id: TargetId) {
  closeMenu();
  if (id !== state.target) {
    props.selectTarget(id);
    draw();
  }
}

function buildTarget() {
  el.targetMark = h('span');
  el.targetName = h('span', { class: 'al-select-name' });
  el.target = h(
    'button',
    { type: 'button', id: 'al-target', class: 'al-select', 'aria-haspopup': 'listbox', 'aria-expanded': 'false', 'aria-controls': 'al-target-list', 'aria-describedby': 'al-target-label' },
    el.targetMark,
    el.targetName,
    icon('chevron', 'i al-chev'),
  );
  el.menu = h('div', { id: 'al-target-list', class: 'al-menu', role: 'listbox', tabindex: -1, 'aria-labelledby': 'al-target-label' });
  if (popover()) el.menu.setAttribute('popover', 'manual');
  else el.menu.hidden = true;
  for (const ti of UI_TARGETS) {
    const o = h('div', { role: 'option', id: `al-opt-${ti.id}`, 'data-id': ti.id, 'aria-selected': 'false' }, mark(ti.id), h('span', { class: 'al-opt-name' }, ti.name, ...(ti.legacy ? [h('span', { class: 't-tag', text: t('target.legacy') })] : [])), icon('check', 'i al-tick'));
    o.addEventListener('click', () => choose(ti.id));
    o.addEventListener('pointermove', () => activate(UI_TARGETS.indexOf(ti)));
    el.menu.append(o);
  }
  el.target.addEventListener('click', () => (menuOpen() ? closeMenu() : openMenu()));
  el.target.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      openMenu();
    }
  });
  el.menu.addEventListener('keydown', (e) => {
    const opts = options();
    const cur = opts.findIndex((o) => o.classList.contains('active'));
    const cols = getComputedStyle(el.menu).gridTemplateColumns.split(' ').length;
    const k = e.key;
    if (k === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeMenu();
    } else if (k === 'Tab') closeMenu(false);
    else if (k === 'Enter' || k === ' ') {
      e.preventDefault();
      choose(opts[cur].dataset.id as TargetId);
    } else if (k === 'ArrowDown') activate(cur + cols);
    else if (k === 'ArrowUp') activate(cur - cols);
    else if (k === 'ArrowRight') activate(cur + 1);
    else if (k === 'ArrowLeft') activate(cur - 1);
    else if (k === 'Home') activate(0);
    else if (k === 'End') activate(opts.length - 1);
    else if (k.length === 1 && /\S/.test(k)) {
      const n = opts.length;
      for (let s = 1; s <= n; s++) {
        const o = opts[(cur + s) % n];
        if (o.textContent!.toLowerCase().startsWith(k.toLowerCase())) return activate((cur + s) % n);
      }
      return;
    } else return;
    if (k.startsWith('Arrow') || k === 'Home' || k === 'End') e.preventDefault();
  });
  el.menu.addEventListener('focusout', (e) => {
    const to = e.relatedTarget as Node | null;
    if (!to || (!el.menu.contains(to) && to !== el.target)) closeMenu(false);
  });
  document.addEventListener('pointerdown', (e) => {
    const n = e.target as Node;
    if (menuOpen() && !el.menu.contains(n) && !el.target.contains(n)) closeMenu(false);
  });
  window.addEventListener('resize', () => menuOpen() && placeMenu());
  return h('div', { class: 'field al-client' }, h('span', { class: 'label', id: 'al-target-label', text: t('al.target') }), el.target, el.menu);
}

function drawTarget() {
  const info = TARGETS.find((x) => x.id === state.target)!;
  el.targetMark.replaceWith((el.targetMark = mark(info.id)));
  el.targetName.textContent = info.name;
  for (const o of options()) o.setAttribute('aria-selected', String(o.dataset.id === info.id));
}

/* ---------- server ---------- */

function buildServer() {
  el.via = h('span', { id: 'al-server-name' });
  el.switchBtn = h('button', { type: 'button', class: 'al-text-btn', id: 'al-switch' });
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
    { class: 'al-custom al-group' },
    field(t('al.customLabel'), 'al-custom', el.customInput, el.customStatus, h('span', { class: 'hint', id: 'al-custom-hint' }, t('al.customHint'), ' ', docs)),
  );
  el.foot = h('div', { class: 'al-foot' }, h('p', { class: 'al-via' }, el.via, h('span', { class: 'al-dot', 'aria-hidden': 'true', text: '·' }), el.switchBtn));
}

function buildToken() {
  el.token = h('input', { type: 'password', id: 'al-token', autocomplete: 'off', spellcheck: 'false', 'aria-describedby': 'al-token-hint al-token-link' });
  el.token.addEventListener('input', () => {
    state.token = el.token.value;
    saveToken(state.server, state.token, el.remember.checked);
    short = null;
    props.onServer();
    draw();
  });
  el.tokenToggle = h('button', { type: 'button', class: 'btn', 'aria-controls': 'al-token', 'aria-pressed': 'false', text: t('al.show') });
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
  el.tokenBox = h(
    'div',
    { class: 'field al-token al-group' },
    h('label', { for: 'al-token', text: t('al.token') }),
    h('div', { class: 'field-inline' }, el.token, el.tokenToggle),
    el.tokenHint,
    h('label', { class: 'check', for: 'al-remember' }, el.remember, h('span', { text: t('al.remember') })),
    h('span', { class: 'hint', id: 'al-token-link', text: t('al.tokenInLink') }),
    el.tokenAdmin,
  );
}

function build() {
  built = true;
  const dlg = $<HTMLDialogElement>('autolink');
  el.dlg = dlg;
  const close = h('button', { type: 'button', class: 'btn ghost sheet-close', 'aria-label': t('al.close') }, icon('x'));
  close.addEventListener('click', () => dlg.close());
  buildServer();
  buildToken();
  el.opsNote = h('p', { class: 'al-note' });
  el.fetchAs = h('div', { class: 'al-fetch-as' });
  el.out = h('div', { class: 'al-out', id: 'al-out' });
  el.top = h('div', { class: 'al-top' });

  dlg.replaceChildren(
    h(
      'div',
      { class: 'sheet-head' },
      h('span', { class: 'al-badge', 'aria-hidden': 'true' }, icon('link')),
      h('div', { class: 'al-titles' }, h('h2', { id: 'autolink-title', class: 'sheet-title', text: t('al.title') }), h('p', { class: 'sheet-lead', id: 'autolink-lead', text: t('al.lead') })),
      close,
    ),
    h('div', { class: 'sheet-body' }, el.top, h('div', { class: 'al-grid' }, buildSource(), buildTarget()), el.fetchAs, el.tokenBox, el.opsNote, el.out, el.foot),
  );
  dlg.setAttribute('aria-describedby', 'autolink-lead');
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close());
  dlg.addEventListener('cancel', (e) => {
    if (menuOpen()) {
      e.preventDefault();
      closeMenu();
    }
  });
  dlg.addEventListener('close', () => closeMenu(false));
  narrow?.addEventListener('change', () => dlg.open && draw());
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
  const ok = isValidBase(v);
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

function isValidBase(v: string): boolean {
  try {
    normaliseBase(v);
    return isHttpUrl(v);
  } catch {
    return false;
  }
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
  // Without a site server the address is the first thing to fill; otherwise it waits in the footer.
  const home = state.siteBase ? el.foot : el.top;
  if (el.custom.parentElement !== home) home.prepend(el.custom);
  el.foot.hidden = !state.siteBase;
  el.via.textContent = t('al.via', { host: hostOf(site ? state.siteBase : state.server) });
  el.switchBtn.textContent = t(site || !state.siteBase ? 'al.useCustom' : 'al.backToSite');
  el.switchBtn.hidden = !state.siteBase ? true : site ? !el.custom.hidden : false;
  (el.switchBtn.previousElementSibling as HTMLElement).hidden = el.switchBtn.hidden;
  if (!state.siteBase || custom) el.custom.hidden = false;
  if (document.activeElement !== el.customInput && custom) el.customInput.value = state.server;
  el.customStatus.textContent = !custom ? '' : si === undefined ? t('al.checking') : si === null ? t('al.unreachable') : t('al.connected');
  el.customStatus.dataset.state = !custom ? '' : si === undefined ? '' : si ? 'ok' : 'bad';
  el.tokenBox.hidden = !si?.auth;
  el.tokenHint.textContent = site ? t('al.tokenSiteHint') : t('al.tokenCustomHint');
  el.tokenAdmin.textContent = site ? t('al.tokenAdmin') : '';
  el.tokenAdmin.hidden = !site;
}

/* ---------- result ---------- */

function qrCard(link: string | null, client: string): HTMLElement {
  const img = h('div', { class: 'qr-img' });
  if (link) {
    try {
      img.innerHTML = qrSvg(encodeQr(link, 'M'));
      const svg = img.querySelector('svg');
      svg?.setAttribute('role', 'img');
      svg?.setAttribute('aria-label', t('al.qr', { client }));
    } catch {
      link = null; // too long for a QR code: a short link fixes that
    }
  }
  if (!link) {
    img.classList.add('empty');
    img.replaceChildren(icon('qr'));
    img.setAttribute('aria-hidden', 'true');
  }
  const fig = h('figure', { class: 'al-qr' }, img, h('figcaption', { text: t('al.scan') }));
  if (!narrow?.matches) return fig;
  const d = h('details', { class: 'al-qr-fold' }, h('summary', {}, icon('qr'), h('span', { text: t('al.qrToggle') }), icon('chevron', 'i al-chev')), fig);
  if (!link) {
    d.setAttribute('aria-hidden', 'true');
    d.setAttribute('inert', '');
  }
  return d;
}

/** The result area with nothing to show yet: the same shape, quiet, and one line on what it needs. */
function preview(text: string, tone: '' | 'lock' | 'bad' = '') {
  const info = TARGETS.find((x) => x.id === state.target)!;
  const skel = h('div', { class: 'al-linkbox skeleton', 'aria-hidden': 'true' }, h('i'), h('i'));
  const btn = (cls: string, ic: string, label: string) => {
    const b = h('button', { type: 'button', class: `btn ${cls}`, disabled: true, tabindex: -1 }, icon(ic), h('span', { text: label }));
    return b;
  };
  const actions = h('div', { class: 'al-actions', 'aria-hidden': 'true', inert: true }, btn('primary', 'copy', t('al.copy')), btn('', 'link', t('al.short')), btn('', 'check', t('al.test')));
  el.out.replaceChildren(
    h(
      'div',
      { class: 'al-result is-preview' },
      h(
        'div',
        { class: 'al-main' },
        h('span', { class: 'al-eyebrow', text: t('al.linkFor', { client: info.name }) }),
        skel,
        actions,
        h('p', { class: `al-status al-hint ${tone}`, 'data-state': tone === 'bad' ? 'bad' : '' }, tone === 'lock' ? icon('lock') : null, h('span', { text })),
      ),
      qrCard(null, info.name),
    ),
  );
}

function draw() {
  if (!built) return;
  drawServer();
  drawTarget();
  const si = state.serverInfo;
  const max = si?.maxUrls ?? 8;
  const info = TARGETS.find((x) => x.id === state.target)!;
  drawSource(max);
  renderClientPicker(el.fetchAs, si, () => {
    short = null;
    draw();
    props.onServer();
  });
  el.opsNote.textContent = activeOps(state.ops).length ? t('al.opsNote') : '';
  el.opsNote.hidden = !activeOps(state.ops).length;

  const sources = splitSources(state.source);
  if (!state.server.trim() || si === null) return preview(t('al.lockedNoServer'), 'lock');
  if (si === undefined) return preview(t('al.checking'));
  if (!sources.length) return preview(t('al.fill'));
  if (!sources.every(isHttpUrl)) return preview(t('al.badSource'), 'bad');
  if (sources.length * Math.max(1, activeClients(si).length) > si.maxUrls) return preview(t('al.tooMany', { n: si.maxUrls }), 'bad');
  if (si.auth && !state.token.trim()) return preview(t('al.lockedToken'), 'lock');

  const token = si.auth ? state.token : '';
  const long = subLink(state.server, state.target, state.source, effectiveOptions(), token, state.fileName, activeClients(si));
  const isShort = short?.long === long;
  const link = isShort ? short!.link : long;
  const name = state.fileName.trim().replace(/\.[a-z0-9]{1,5}$/i, '') || 'submorph';

  const status = h('p', { class: 'al-status', role: 'status' });
  const setStatus = (text: string, st: '' | 'ok' | 'bad') => {
    const text_ = h('span', { text });
    status.replaceChildren(...(st === 'ok' ? [icon('check'), text_] : st === 'bad' ? [icon('alert'), text_] : [text_]));
    status.dataset.state = st;
  };
  const copied = async (btn: HTMLElement) => {
    if (await copyText(link)) {
      setStatus(t('output.copied'), 'ok');
      btn.classList.add('done');
      setTimeout(() => btn.classList.remove('done'), 1600);
    } else setStatus(t('copy.failed'), 'bad');
  };
  const copyIcon = h('button', { type: 'button', class: 'al-in-btn icon-only al-copy', 'aria-label': t('output.copy') }, icon('copy', 'i ic-copy'), icon('check', 'i ic-done'));
  copyIcon.addEventListener('click', () => void copied(copyIcon));
  const copyBtn = h('button', { type: 'button', class: 'btn primary' }, icon('copy', 'i ic-copy'), icon('check', 'i ic-done'), h('span', { text: t('al.copy') }));
  copyBtn.addEventListener('click', () => void copied(copyBtn));
  const shortBtn = h('button', { type: 'button', class: 'btn' }, icon('link'), h('span', { text: t('al.short') }));
  shortBtn.hidden = !si.shortLinks || isShort;
  shortBtn.addEventListener('click', async () => {
    shortBtn.disabled = true;
    try {
      short = { long, link: await shortLink(state.server, long, token) };
      const ok = await copyText(short.link);
      pending = ok ? { text: t('al.shortMade'), state: 'ok' } : null;
      draw();
    } catch (e) {
      shortBtn.disabled = false;
      setStatus(errorText(e), 'bad');
    }
  });
  const testBtn = h('button', { type: 'button', class: 'btn' }, icon('check'), h('span', { text: t('al.test') }));
  testBtn.addEventListener('click', async () => {
    testBtn.disabled = true;
    setStatus(t('al.testing'), '');
    try {
      const r = await testLink(link);
      const parts = [r.nodes === null ? t('al.testOkPlain') : t('al.testOk', { n: r.nodes })];
      if (r.dropped) parts.push(t('al.testDropped', { d: r.dropped, client: info.name }));
      setStatus(parts.join(getLang() === 'zh' ? '' : ' '), 'ok');
    } catch (e) {
      setStatus(errorText(e), 'bad');
    } finally {
      testBtn.disabled = false;
    }
  });
  const il = importLink(state.target, link, name);
  const importBtn = il ? h('a', { class: 'btn', href: il.href, rel: 'noopener' }, icon('arrow'), h('span', { text: t('al.import', { client: il.client }) }), il.unofficial ? h('span', { class: 'tag', text: t('al.unofficial') }) : null) : null;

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
        h('span', { class: 'al-eyebrow', text: t(isShort ? 'al.shortFor' : 'al.linkFor', { client: info.name }) }),
        h('div', { class: 'al-linkbox' }, h('code', { class: 'al-link', text: isShort ? link : redactToken(link) }), copyIcon),
        h('div', { class: 'al-actions' }, copyBtn, shortBtn, testBtn, importBtn),
        status,
        il ? null : h('p', { class: 'al-note', text: t('al.noScheme', { client: info.name }) }),
      ),
      qrCard(link, info.name),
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
  grow();
  const first = !state.server.trim() ? el.customInput : !el.tokenBox.hidden && !state.token ? el.token : !state.source.trim() ? el.source : (el.out.querySelector('.btn.primary') as HTMLElement | null);
  first?.focus();
}

/** Redraws after the client, options or subscription changed elsewhere. */
export function refreshAutolink() {
  if (built && el.dlg.open) draw();
}
