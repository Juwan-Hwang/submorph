/**
 * "Fetch as": the clients a subscription is fetched as through the server
 * (`client=` on /api/fetch and /sub links). Browsers cannot set the
 * User-Agent, so the choice only applies when a server is in use. Shared by
 * the fetch row and the auto-update link sheet; both read `state.clients`.
 */
import { t } from '../i18n';
import { MAX_CLIENTS, type ServerInfo } from '../serverClient';
import { state } from '../state';
import { h, store } from './dom';

/** The chosen clients the server knows, in the order they were chosen. */
export function activeClients(si: ServerInfo | null | undefined): string[] {
  const known = new Set((si?.clients ?? []).map((c) => c.id));
  return state.clients.filter((c) => known.has(c));
}

function setClients(ids: string[]) {
  state.clients = ids.slice(0, MAX_CLIENTS);
  store.set('clients', state.clients.length ? JSON.stringify(state.clients) : '');
}

/**
 * Draws the picker into `box` for the server `si` (hidden without one);
 * `onChange` runs after the choice changed.
 */
export function renderClientPicker(box: HTMLElement, si: ServerInfo | null | undefined, onChange: () => void) {
  const list = si?.clients ?? [];
  box.hidden = !list.length;
  if (!list.length) {
    box.replaceChildren();
    return;
  }
  const chosen = activeClients(si);
  const nameOf = (id: string) => list.find((c) => c.id === id)?.name ?? id;
  const summary = chosen.length ? chosen.map(nameOf).join(', ') : t('fetchAs.default', { name: list[0].name });
  const wasOpen = box.querySelector('details')?.open ?? false;
  const chips = list.map((c) => {
    const on = chosen.includes(c.id);
    const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(on), text: c.name });
    b.disabled = !on && chosen.length >= MAX_CLIENTS;
    b.addEventListener('click', () => {
      setClients(on ? chosen.filter((x) => x !== c.id) : [...chosen, c.id]);
      onChange();
    });
    return b;
  });
  const d = h(
    'details',
    { class: 'fetch-as' },
    h('summary', {}, h('span', { class: 'fetch-as-label', text: t('fetchAs.label') }), h('span', { class: 'fetch-as-value', text: summary })),
    h('div', { class: 'chips' }, ...chips),
    h('p', { class: 'hint', text: t('fetchAs.hint', { n: MAX_CLIENTS }) }),
  );
  d.open = wasOpen;
  box.replaceChildren(d);
}
