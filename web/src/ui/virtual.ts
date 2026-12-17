/**
 * Windowed rendering for long lists (output lines, node rows, matrix rows):
 * only rows near the viewport exist in the DOM, with two spacers keeping the
 * scroll height exact. Below `threshold` rows everything is rendered so the
 * browser's find-in-page still works on normal inputs.
 */

export interface Window {
  start: number;
  end: number;
}

/** Rows [start, end) to render for a scroll position. Pure; tested. */
export function windowFor(scrollTop: number, viewport: number, rowH: number, count: number, overscan = 12): Window {
  if (count <= 0) return { start: 0, end: 0 };
  const first = Math.floor(Math.max(0, scrollTop) / rowH);
  const visible = Math.ceil(Math.max(viewport, rowH) / rowH);
  const start = Math.max(0, Math.min(count - 1, first - overscan));
  const end = Math.min(count, first + visible + overscan);
  return { start, end: Math.max(end, start + 1) };
}

export interface VirtualOpts {
  scroller: HTMLElement;
  body: HTMLElement;
  rowHeight: number;
  render: (i: number) => HTMLElement;
  spacer: (height: number) => HTMLElement;
  threshold?: number;
  /** Offset of `body` from the top of `scroller`'s content (e.g. a sticky table header). */
  offset?: () => number;
  /** Called with the first rendered row (0 when not virtual), e.g. to offset line numbers. */
  onWindow?: (start: number) => void;
}

export class VirtualList {
  private count = 0;
  private win: Window = { start: -1, end: -1 };
  private raf = 0;
  private readonly threshold: number;

  constructor(private o: VirtualOpts) {
    this.threshold = o.threshold ?? 600;
    o.scroller.addEventListener('scroll', () => this.schedule(), { passive: true });
    if (typeof ResizeObserver === 'function') new ResizeObserver(() => this.schedule()).observe(o.scroller);
  }

  get virtual(): boolean {
    return this.count > this.threshold;
  }

  /** Replace the content: `count` rows, rendered on demand. */
  set(count: number) {
    this.count = count;
    this.win = { start: -1, end: -1 };
    if (!this.virtual) {
      this.o.onWindow?.(0);
      const frag = document.createDocumentFragment();
      for (let i = 0; i < count; i++) frag.append(this.o.render(i));
      this.o.body.replaceChildren(frag);
      return;
    }
    this.update();
  }

  scrollToRow(i: number) {
    this.o.scroller.scrollTop = i * this.o.rowHeight + (this.o.offset?.() ?? 0);
    this.update();
  }

  private schedule() {
    if (!this.virtual || this.raf) return;
    this.raf = requestAnimationFrame(() => {
      this.raf = 0;
      this.update();
    });
  }

  private update() {
    if (!this.virtual) return;
    const { scroller, rowHeight } = this.o;
    const top = scroller.scrollTop - (this.o.offset?.() ?? 0);
    const w = windowFor(top, scroller.clientHeight || 600, rowHeight, this.count);
    if (w.start === this.win.start && w.end === this.win.end) return;
    this.win = w;
    this.o.onWindow?.(w.start);
    const frag = document.createDocumentFragment();
    frag.append(this.o.spacer(w.start * rowHeight));
    for (let i = w.start; i < w.end; i++) frag.append(this.o.render(i));
    frag.append(this.o.spacer((this.count - w.end) * rowHeight));
    this.o.body.replaceChildren(frag);
  }
}
