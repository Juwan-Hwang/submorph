/**
 * The "Process" panel: node filters, renaming, properties, groups, rule
 * presets, output options. Renders from the Ops object; every change calls
 * back with a new Ops (text fields debounced by the caller).
 */
import type { OptionSpec, Options, TargetId } from '../engine';
import { getLang, t, type Key } from '../i18n';
import { h, icon } from './dom';
import { activeOps, type Ops, type RulePreset, type Tri } from './ops';
import { CATEGORIES, categoriesFor } from './pipeline';

export interface ProcessProps {
  ops: Ops;
  options: Options;
  specs: OptionSpec[];
  /** The selected client: options for other clients are not shown. */
  target: TargetId;
  fileName: string;
  defaultFile: string;
  protocols: string[];
  onOps: (o: Ops, now: boolean) => void;
  onOption: (key: string, v: boolean | string) => void;
  onFileName: (v: string) => void;
  onReset: () => void;
}

const COMMON_PROTOCOLS = ['ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'naive', 'wireguard', 'socks', 'http', 'ssh'];
let uid = 0;

/** Which sections were open, kept across re-renders. */
const open = new Set<string>(['filter']);

export function renderProcess(root: HTMLElement, p: ProcessProps) {
  const o = { ...p.ops, excludeTypes: [...p.ops.excludeTypes] };
  const set = <K extends keyof Ops>(k: K, v: Ops[K], now = true) => {
    o[k] = v;
    p.onOps({ ...o, excludeTypes: [...o.excludeTypes] }, now);
    for (const d of root.querySelectorAll<HTMLElement>('details[data-sec]')) d.querySelector('.dot')?.toggleAttribute('hidden', !secActive(d.dataset.sec!, o));
  };
  const n = activeOps(o).length;

  const text = (k: 'include' | 'exclude' | 'prefix', label: Key, hint?: Key, mono = true) => {
    const id = `p-${k}-${++uid}`;
    const inp = h('input', { type: 'text', id, spellcheck: 'false', autocomplete: 'off', 'aria-describedby': hint ? `${id}-h` : undefined, class: mono ? 'mono' : undefined });
    inp.value = o[k];
    inp.addEventListener('input', () => set(k, inp.value, false));
    return h('div', { class: 'field' }, h('label', { for: id, text: t(label) }), inp, hint ? h('span', { class: 'hint', id: `${id}-h`, text: t(hint) }) : null);
  };
  const area = (k: 'rename' | 'customRules', label: Key, hint: Key, ph: string) => {
    const id = `p-${k}-${++uid}`;
    const ta = h('textarea', { id, spellcheck: 'false', rows: '3', placeholder: ph, 'aria-describedby': `${id}-h` });
    ta.value = o[k];
    ta.addEventListener('input', () => set(k, ta.value, false));
    return h('div', { class: 'field' }, h('label', { for: id, text: t(label) }), ta, h('span', { class: 'hint', id: `${id}-h`, text: t(hint) }));
  };
  const check = (k: 'dropInfo' | 'dedupe' | 'appendType' | 'autoGroup' | 'regionGroups' | 'nodesOnly', label: Key) => {
    const c = h('input', { type: 'checkbox' });
    c.checked = o[k];
    c.addEventListener('change', () => set(k, c.checked));
    return h('label', { class: 'check' }, c, h('span', { text: t(label) }));
  };
  const seg = <V extends string>(label: Key, value: V, choices: [V, Key][], on: (v: V) => void) => {
    const g = h('div', { class: 'seg seg-sm', role: 'radiogroup', 'aria-label': t(label) });
    const buttons = choices.map(([v, k]) => {
      const b = h('button', { type: 'button', role: 'radio', 'aria-checked': String(v === value), tabindex: v === value ? '0' : '-1', text: t(k) });
      b.addEventListener('click', () => {
        for (const x of buttons) {
          x.setAttribute('aria-checked', String(x === b));
          x.tabIndex = x === b ? 0 : -1;
        }
        on(v);
      });
      b.addEventListener('keydown', (e) => {
        const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
        if (!d) return;
        e.preventDefault();
        const j = (buttons.indexOf(b) + d + buttons.length) % buttons.length;
        buttons[j].click();
        buttons[j].focus();
      });
      return b;
    });
    g.append(...buttons);
    return h('div', { class: 'row2' }, h('span', { class: 'label', text: t(label) }), g);
  };
  const tri = (k: 'udp' | 'tfo' | 'scv', label: Key) =>
    seg<Tri>(label, o[k], [
      ['keep', 'proc.triKeep'],
      ['on', 'proc.triOn'],
      ['off', 'proc.triOff'],
    ], (v) => set(k, v));

  const types = h('div', { class: 'chips', role: 'group', 'aria-label': t('proc.types') });
  for (const proto of [...new Set([...p.protocols, ...COMMON_PROTOCOLS])]) {
    const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(o.excludeTypes.includes(proto)), text: proto });
    b.addEventListener('click', () => {
      const on = !o.excludeTypes.includes(proto);
      b.setAttribute('aria-pressed', String(on));
      set('excludeTypes', on ? [...o.excludeTypes, proto] : o.excludeTypes.filter((x) => x !== proto));
    });
    types.append(b);
  }

  const rules = h('div', { class: 'radios', role: 'radiogroup', 'aria-label': t('proc.rules') });
  const rname = `p-rules-${++uid}`;
  // Category picker for the custom choice (like Sublink Worker's rule selection); starts from the last preset.
  const cats = h('div', { class: 'chips', role: 'group', 'aria-label': t('proc.rulesPick'), hidden: o.rules !== 'custom' });
  const catLabel = (c: (typeof CATEGORIES)[number]) => (c.group ?? t(`proc.cat.${c.id}` as Key));
  for (const c of CATEGORIES) {
    const b = h('button', { type: 'button', class: 'chip', 'aria-pressed': String(o.ruleSets.includes(c.id)), text: catLabel(c) });
    b.addEventListener('click', () => {
      const on = !o.ruleSets.includes(c.id);
      b.setAttribute('aria-pressed', String(on));
      set('ruleSets', on ? CATEGORIES.filter((x) => x.id === c.id || o.ruleSets.includes(x.id)).map((x) => x.id) : o.ruleSets.filter((x) => x !== c.id));
    });
    cats.append(b);
  }
  for (const [v, k] of [
    ['keep', 'proc.rulesKeep'],
    ['minimal', 'proc.rulesMinimal'],
    ['balanced', 'proc.rulesBalanced'],
    ['full', 'proc.rulesFull'],
    ['custom', 'proc.rulesCustom'],
  ] as [RulePreset, Key][]) {
    const r = h('input', { type: 'radio', name: rname, value: v });
    r.checked = o.rules === v;
    r.addEventListener('change', () => {
      if (v === 'custom' && !o.ruleSets.length) {
        o.ruleSets = categoriesFor({ rules: o.rules === 'keep' ? 'balanced' : o.rules, ruleSets: [] }).map((c) => c.id);
        for (const [i, b] of [...cats.children].entries()) b.setAttribute('aria-pressed', String(o.ruleSets.includes(CATEGORIES[i].id)));
      }
      cats.hidden = v !== 'custom';
      set('rules', v);
    });
    rules.append(h('label', { class: 'radio' }, r, h('span', { text: t(k) })));
  }

  const lang = getLang();
  const help = (s: OptionSpec, id: string) => (s.help ? h('span', { class: 'hint', id: `${id}-help`, style: 'display:block;color:var(--muted);font-size:12px', text: s.help[lang] }) : null);
  const engineOpts = p.specs
    .filter((s) => !s.targets || s.targets.includes(p.target))
    .flatMap((s) => {
      const id = `opt-${s.key}`;
      if (s.type === 'bool') {
        const c = h('input', { type: 'checkbox', role: 'switch', class: 'switch', id, 'aria-describedby': s.help ? `${id}-help` : undefined });
        c.checked = (p.options[s.key] ?? s.default) === true;
        c.addEventListener('change', () => p.onOption(s.key, c.checked));
        return [h('div', { class: 'check' }, c, h('span', {}, h('label', { for: id, text: s.label[lang], style: 'font-weight:600' }), help(s, id)))];
      }
      if (s.type === 'enum' && s.choices?.length) {
        const sel = h('select', { id, 'aria-describedby': s.help ? `${id}-help` : undefined });
        const cur = String(p.options[s.key] ?? s.default);
        for (const c of s.choices) sel.append(h('option', { value: c, text: c, selected: c === cur }));
        sel.addEventListener('change', () => p.onOption(s.key, sel.value));
        return [h('div', { class: 'field' }, h('label', { for: id, text: s.label[lang] }), sel, help(s, id))];
      }
      return [];
    });
  const fid = `p-file-${++uid}`;
  const file = h('input', { type: 'text', id: fid, spellcheck: 'false', placeholder: p.defaultFile, class: 'mono' });
  file.value = p.fileName;
  file.addEventListener('input', () => p.onFileName(file.value));

  const sec = (key: string, title: Key, ...kids: (Node | null)[]) => {
    const d = h('details', { class: 'proc-sec', 'data-sec': key }, h('summary', {}, icon('chevron'), h('span', { text: t(title) }), h('i', { class: 'dot', hidden: !secActive(key, o), 'aria-hidden': 'true' })), h('div', { class: 'proc-body' }, ...kids));
    d.open = open.has(key);
    d.addEventListener('toggle', () => (d.open ? open.add(key) : open.delete(key)));
    return d;
  };

  const reset = h('button', { type: 'button', class: 'btn ghost small', disabled: n === 0 }, t('proc.reset'));
  reset.addEventListener('click', p.onReset);
  root.replaceChildren(
    h('div', { class: 'proc-head' }, h('span', { text: n ? t('proc.active', { n }) : t('proc.none') }), reset),
    sec(
      'filter',
      'proc.filter',
      text('include', 'proc.include', 'proc.regexHint'),
      text('exclude', 'proc.exclude'),
      h('div', { class: 'field' }, h('span', { class: 'label', text: t('proc.types') }), types),
      check('dropInfo', 'proc.dropInfo'),
      check('dedupe', 'proc.dedupe'),
    ),
    sec(
      'names',
      'proc.names',
      area('rename', 'proc.rename', 'proc.renameHint', 'IPLC => \n香港 => HK'),
      text('prefix', 'proc.prefix', undefined, false),
      seg('proc.flag', o.flag, [
        ['keep', 'proc.flagKeep'],
        ['add', 'proc.flagAdd'],
        ['remove', 'proc.flagRemove'],
      ], (v) => set('flag', v)),
      check('appendType', 'proc.appendType'),
      seg('proc.sort', o.sort, [
        ['none', 'proc.sortNone'],
        ['name', 'proc.sortName'],
        ['region', 'proc.sortRegion'],
      ], (v) => set('sort', v)),
    ),
    sec('props', 'proc.props', tri('udp', 'proc.udp'), tri('tfo', 'proc.tfo'), tri('scv', 'proc.scv')),
    sec('groups', 'proc.groups', check('autoGroup', 'proc.autoGroup'), check('regionGroups', 'proc.regionGroups')),
    sec('rules', 'proc.rules', rules, cats, area('customRules', 'proc.custom', 'proc.customHint', 'DOMAIN-SUFFIX,example.com,DIRECT')),
    sec('output', 'proc.output', ...engineOpts, check('nodesOnly', 'proc.nodesOnly'), h('div', { class: 'field' }, h('label', { for: fid, text: t('proc.fileName') }), file)),
    h('p', { class: 'proc-note', text: t('proc.pivotNote') }),
  );
}

const SECTIONS: Record<string, (keyof Ops)[]> = {
  filter: ['include', 'exclude', 'excludeTypes', 'dropInfo', 'dedupe'],
  names: ['rename', 'prefix', 'flag', 'appendType', 'sort'],
  props: ['udp', 'tfo', 'scv'],
  groups: ['autoGroup', 'regionGroups'],
  rules: ['rules', 'ruleSets', 'customRules'],
  output: ['nodesOnly'],
};
function secActive(key: string, o: Ops): boolean {
  const a = activeOps(o);
  return (SECTIONS[key] ?? []).some((k) => a.includes(k));
}
