/**
 * Command palette (lazy-loaded): a modal <dialog> with a combobox over a
 * listbox, fuzzy-ranked, keyboard-first. Background is inert while open.
 */
import { UI_TARGETS, type TargetId } from '../engine';
import { getLang, t, type Key } from '../i18n';
import { TABS, state, type Tab } from '../state';
import { h } from './dom';
import { rank } from './fuzzy';

export interface Command {
  id: string;
  label: string;
  keywords?: string;
  hint?: string;
  current?: boolean;
  run: () => unknown;
}
export interface PaletteProps {
  placeholder: string;
  label: string;
  empty: string;
  hint: string;
  groups: { name: string; items: Command[] }[];
}

export function openPalette(dlg: HTMLDialogElement, p: PaletteProps) {
  if (dlg.open) return;
  const input = h('input', {
    type: 'text',
    role: 'combobox',
    'aria-expanded': 'true',
    'aria-controls': 'palette-list',
    'aria-autocomplete': 'list',
    'aria-label': p.label,
    placeholder: p.placeholder,
    autocomplete: 'off',
    spellcheck: 'false',
  });
  const list = h('ul', { id: 'palette-list', role: 'listbox', 'aria-label': p.label });
  let items: Command[] = [];
  let active = 0;

  const draw = () => {
    const q = input.value;
    list.replaceChildren();
    items = [];
    for (const g of p.groups) {
      const hits = rank(g.items, q, (c) => `${c.label} ${c.keywords ?? ''}`);
      if (!hits.length) continue;
      list.append(h('li', { class: 'p-group', role: 'presentation', text: g.name }));
      for (const c of hits) {
        const i = items.length;
        items.push(c);
        const li = h('li', { role: 'option', id: `pc-${c.id}`, 'aria-selected': 'false' }, h('span', { text: c.label }), c.current ? h('span', { class: 'cur', 'aria-hidden': 'true', text: '●' }) : null, c.hint ? h('span', { class: 'hint', text: c.hint }) : null);
        li.addEventListener('mousemove', () => select(i, false));
        li.addEventListener('click', () => run(i));
        list.append(li);
      }
    }
    if (!items.length) list.append(h('li', { class: 'p-group', role: 'presentation', text: p.empty }));
    select(q ? 0 : Math.max(0, items.findIndex((c) => c.current)), true);
  };
  const select = (i: number, scroll: boolean) => {
    active = Math.max(0, Math.min(items.length - 1, i));
    for (const el of list.querySelectorAll('[role=option]')) el.setAttribute('aria-selected', 'false');
    const el = items[active] && document.getElementById(`pc-${items[active].id}`);
    if (el) {
      el.setAttribute('aria-selected', 'true');
      input.setAttribute('aria-activedescendant', el.id);
      if (scroll) el.scrollIntoView({ block: 'nearest' });
    } else input.removeAttribute('aria-activedescendant');
  };
  const run = (i: number) => {
    const c = items[i];
    dlg.close();
    if (c) void c.run();
  };
  input.addEventListener('input', draw);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      select(active + (e.key === 'ArrowDown' ? 1 : -1), true);
    } else if (e.key === 'Home' && e.ctrlKey) select(0, true);
    else if (e.key === 'Enter') {
      e.preventDefault();
      run(active);
    }
  });
  dlg.replaceChildren(
    h('h2', { id: 'palette-label', class: 'sr-only', text: p.label }),
    h('div', { class: 'p-input' }, svgSearch(), input),
    list,
    h('div', { class: 'p-foot', text: p.hint }),
  );
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close(), { once: true });
  draw();
  dlg.showModal();
  input.focus();
}

function svgSearch() {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('class', 'i');
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-search');
  s.append(u);
  return s;
}

export interface CommandApi {
  mod: string;
  selectTarget: (id: TargetId) => void;
  copy: () => unknown;
  download: () => unknown;
  paste: () => unknown;
  file: () => unknown;
  demo: () => unknown;
  clear: () => unknown;
  process: () => unknown;
  setup: () => unknown;
  autolink: () => unknown;
  open: (url: string) => unknown;
  tab: (t: Tab) => void;
  theme: () => void;
  lang: () => unknown;
  option: (key: string, v: boolean) => void;
}

const REPO = 'https://github.com/Juwan-Hwang/submorph';

const TAB_KEY: Record<Tab, Key> = { output: 'tab.output', nodes: 'tab.nodes', diagnostics: 'tab.diagnostics', compare: 'tab.compare', matrix: 'tab.matrix', share: 'tab.share' };

/** Builds every command from the current state and opens the palette. */
export function openCommands(dlg: HTMLDialogElement, a: CommandApi) {
  const m = state.matrix;
  const total = m?.rows.length ?? 0;
  openPalette(dlg, {
    placeholder: t('palette.placeholder'),
    label: t('palette.label'),
    empty: t('palette.empty'),
    hint: t('palette.hint'),
    groups: [
      {
        name: t('palette.groupTargets'),
        items: UI_TARGETS.map((ti, i) => ({
          id: `t-${ti.id}`,
          label: ti.name,
          keywords: [ti.id, ...ti.aliases].join(' '),
          hint: total && state.result ? t('cmd.kept', { kept: m!.totals[i], total }) : undefined,
          current: ti.id === state.target,
          run: () => a.selectTarget(ti.id),
        })),
      },
      {
        name: t('palette.groupActions'),
        items: [
          { id: 'copy', label: t('cmd.copy'), run: a.copy },
          { id: 'dl', label: t('cmd.download'), hint: `${a.mod} S`, run: a.download },
          { id: 'paste', label: t('cmd.paste'), run: a.paste },
          { id: 'file', label: t('cmd.file'), run: a.file },
          { id: 'demo', label: t('cmd.demo'), run: a.demo },
          { id: 'clear', label: t('cmd.clear'), run: a.clear },
          { id: 'proc', label: t('cmd.process'), run: a.process },
          { id: 'autolink', label: t('cmd.autolink'), keywords: 'sub subscribe link url auto update 订阅 自动更新 短链接 short qr', run: a.autolink },
          { id: 'setup', label: t('cmd.setup'), run: a.setup },
          { id: 'github', label: t('cmd.github'), keywords: 'github source repo star code 源代码 仓库', run: () => a.open(REPO) },
          { id: 'issues', label: t('cmd.issues'), keywords: 'issue bug feedback 问题 反馈', run: () => a.open(`${REPO}/issues`) },
        ],
      },
      { name: t('palette.groupView'), items: TABS.map((tb, i) => ({ id: `v-${tb}`, label: t(TAB_KEY[tb]), hint: `Alt ${i + 1}`, run: () => a.tab(tb) })) },
      {
        name: t('palette.groupSettings'),
        items: [
          { id: 'theme', label: t('cmd.theme'), run: a.theme },
          { id: 'lang', label: t('cmd.lang'), run: a.lang },
          ...state.optionSpecs
            .filter((s) => s.type === 'bool')
            .map((s) => {
              const on = (state.options[s.key] ?? s.default) === true;
              return { id: `o-${s.key}`, label: `${s.label[getLang()]}: ${on ? t('proc.triOn') : t('proc.triOff')}`, run: () => a.option(s.key, !on) };
            }),
        ],
      },
    ],
  });
}
