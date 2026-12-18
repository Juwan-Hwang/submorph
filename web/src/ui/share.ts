/**
 * The Share tab (lazy-loaded): the way into the auto-update link sheet, and
 * the setup permalink (settings only, never a subscription).
 */
import { t } from '../i18n';
import { $, copyText, h, icon } from './dom';

export interface ShareProps {
  toast: (msg: string) => void;
  setupLink: string;
  openAutolink: () => void;
}

export function renderShare(p: ShareProps) {
  const open = h('button', { type: 'button', class: 'btn primary' }, icon('link'), t('share.open'));
  open.addEventListener('click', p.openAutolink);
  $('share-auto').replaceChildren(h('h3', { class: 'share-title', text: t('share.title') }), h('p', { class: 'muted', text: t('share.intro') }), h('div', {}, open));
  const btn = h('button', { type: 'button', class: 'btn small' }, icon('share'), t('share.copySetup'));
  btn.addEventListener('click', async () => p.toast((await copyText(p.setupLink)) ? t('output.copied') : t('copy.failed')));
  $('setup-link').replaceChildren(h('div', {}, h('b', { text: t('share.setup') }), t('share.setupHint')), btn);
}
