/**
 * The Share tab (lazy-loaded): server-mode subscription links, short links,
 * QR code, one-tap import into each client, and the setup permalink.
 */
import { TARGETS } from '../engine';
import { t } from '../i18n';
import { encodeQr, qrSvg } from '../qr';
import { importLink } from '../schemes';
import { ServerLinkError, shortLink, subLink } from '../serverClient';
import { SAMPLE_URL } from '../sample';
import { effectiveOptions, state } from '../state';
import { $, copyText, h, icon, store } from './dom';

export interface ShareProps {
  toast: (msg: string) => void;
  setupLink: string;
  checkServer: (delay?: number) => void;
}

let wired = false;
let props: ShareProps;

function wire() {
  wired = true;
  const server = $<HTMLInputElement>('server');
  const source = $<HTMLTextAreaElement>('source');
  const pname = $<HTMLInputElement>('profile-name');
  const token = $<HTMLInputElement>('server-token');
  // Anything typed while this module was loading wins over the stored state.
  if (server.value.trim()) state.server = server.value;
  else server.value = state.server;
  if (source.value.trim()) state.source = source.value;
  else source.value = state.source;
  pname.value = state.profileName;
  token.value = state.token;
  if (server.value.trim()) props.checkServer(0);
  server.addEventListener('input', () => {
    state.server = server.value;
    state.serverIsSelf = false;
    store.set('server', server.value.trim());
    props.checkServer();
    draw();
  });
  token.addEventListener('input', () => {
    state.token = token.value;
    try {
      sessionStorage.setItem('submorph.token', token.value);
    } catch {
      /* ignore */
    }
    draw();
  });
  source.addEventListener('input', () => {
    state.source = source.value;
    draw();
  });
  pname.addEventListener('input', () => {
    state.profileName = pname.value;
    draw();
  });
}

function status() {
  const el = $('server-status');
  const si = state.serverInfo;
  const needToken = !!si?.auth;
  for (const id of ['server-token', 'server-token-label', 'server-token-hint']) $(id).hidden = !needToken;
  if (!state.server.trim()) {
    el.dataset.state = 'none';
    el.textContent = t('share.static');
  } else if (si === undefined) {
    el.dataset.state = 'none';
    el.textContent = t('share.checking');
  } else if (si === null) {
    el.dataset.state = 'bad';
    el.textContent = t('share.unreachable');
  } else {
    el.dataset.state = 'ok';
    const parts = [t(state.serverIsSelf ? 'share.connectedSelf' : 'share.connectedRemote', { version: si.version })];
    if (si.auth) parts.push(t('share.authNeeded'));
    if (!si.shortLinks) parts.push(t('share.shortOff'));
    el.textContent = parts.join(' ');
  }
}

function qr(link: string, target: string) {
  try {
    $('qr').innerHTML = qrSvg(encodeQr(link, 'M'));
    const svg = $('qr').querySelector('svg');
    svg?.setAttribute('role', 'img');
    svg?.setAttribute('aria-label', t('share.qr', { target }));
    $('qr-cap').textContent = t('share.qr', { target });
    $('qr-fig').hidden = false;
  } catch {
    $('qr-fig').hidden = true; // too long for a QR code
  }
}

function draw() {
  const out = $('share-out');
  const imports = $('imports');
  const info = TARGETS.find((x) => x.id === state.target)!;
  out.replaceChildren();
  imports.replaceChildren();
  $('qr-fig').hidden = true;
  $<HTMLInputElement>('server').placeholder = t('share.serverPlaceholder');
  $<HTMLTextAreaElement>('source').placeholder = SAMPLE_URL;
  status();
  drawSetup();
  if (!state.server.trim() || !state.source.trim()) {
    out.append(h('p', { class: 'note', text: t('share.fill') }));
    return;
  }
  const token = state.serverInfo?.auth ? state.token : '';
  let link: string;
  try {
    link = subLink(state.server, state.target, state.source, effectiveOptions(), token);
  } catch (e) {
    const code = e instanceof ServerLinkError ? e.code : 'bad-base';
    out.append(h('p', { class: 'bad', role: 'alert', text: t(code === 'bad-source' ? 'share.bad-source' : 'share.bad-base') }));
    return;
  }
  const linkCode = h('code', { text: link });
  const copyBtn = h('button', { type: 'button', class: 'btn small primary' }, icon('copy'), t('share.copyLink'));
  copyBtn.addEventListener('click', async () => props.toast((await copyText(link)) ? t('output.copied') : t('copy.failed')));
  const shortBtn = h('button', { type: 'button', class: 'btn small' }, icon('link'), t('share.short'));
  shortBtn.hidden = state.serverInfo !== undefined && !state.serverInfo?.shortLinks;
  shortBtn.addEventListener('click', async () => {
    shortBtn.disabled = true;
    try {
      const s = await shortLink(state.server, link, state.token);
      linkCode.textContent = s;
      link = s;
      props.toast((await copyText(s)) ? t('output.copied') : s);
      qr(s, info.name);
    } catch (e) {
      const code = e instanceof ServerLinkError ? e.code : 'failed';
      props.toast(code === 'unavailable' ? t('share.shortUnavailable') : code === 'auth' ? t('share.shortAuth') : t('share.shortFailed', { msg: e instanceof Error ? e.message : String(e) }));
    } finally {
      shortBtn.disabled = false;
    }
  });
  out.append(h('span', { class: 'note', text: t('share.link', { target: info.name }) }), linkCode, h('div', { class: 'row' }, copyBtn, shortBtn));
  qr(link, info.name);
  const name = state.profileName.trim() || 'submorph';
  const buttons = TARGETS.map((ti) => {
    const url = subLink(state.server, ti.id, state.source, effectiveOptions(), token);
    const il = importLink(ti.id, url, name);
    if (!il) return null;
    return h('a', { class: `btn small${ti.id === state.target ? ' cur' : ''}`, href: il.href, rel: 'noopener' }, t('share.importIn', { client: il.client }), il.unofficial ? h('span', { class: 'tag', text: t('share.unofficial') }) : null);
  }).filter((x): x is HTMLAnchorElement => !!x);
  imports.append(h('h4', { class: 'eyebrow', text: t('share.import') }), h('div', { class: 'imports' }, ...buttons));
  if (!importLink(state.target, link, name)) imports.append(h('p', { class: 'muted small', text: t('share.noScheme', { target: info.name }) }));
}

function drawSetup() {
  const btn = h('button', { type: 'button', class: 'btn small' }, icon('share'), t('share.copySetup'));
  btn.addEventListener('click', async () => props.toast((await copyText(props.setupLink)) ? t('output.copied') : t('copy.failed')));
  $('setup-link').replaceChildren(h('div', {}, h('b', { text: t('share.setup') }), t('share.setupHint')), btn);
}

export function renderShare(p: ShareProps) {
  props = p;
  if (!wired) wire();
  if (document.activeElement !== $('server')) $<HTMLInputElement>('server').value = state.server;
  if (document.activeElement !== $('source')) $<HTMLTextAreaElement>('source').value = state.source;
  draw();
}
