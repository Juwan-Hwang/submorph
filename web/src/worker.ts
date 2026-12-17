/// <reference lib="webworker" />
/**
 * Conversion runs here so a large subscription never blocks typing.
 */
import { EngineError, TARGETS, loadEngine, type ConvertRequest, type Engine } from './engine';
import { EngineCrashed } from './wasm/engine';
import type { MatrixResult, WorkerReply, WorkerRequest } from './workerProtocol';

const ready: Promise<Engine> = loadEngine();

async function matrix(engine: Engine, req: Omit<ConvertRequest, 'target'>): Promise<MatrixResult> {
  if (engine.matrix) return engine.matrix(req);
  const targets = TARGETS.map((t) => t.id);
  const rows = new Map<string, { name: string; protocol: string; cells: (string | null)[] }>();
  const totals: number[] = [];
  for (const [ti, target] of targets.entries()) {
    let kept = 0;
    try {
      const r = await engine.convert({ ...req, target, options: { ...req.options, strict: false } });
      for (const n of r.nodes) {
        let row = rows.get(n.name);
        if (!row) rows.set(n.name, (row = { name: n.name, protocol: n.protocol, cells: new Array(targets.length).fill(null) }));
        if (n.keptByTarget) kept++;
        else row.cells[ti] = r.diagnostics.find((d) => d.node === n.name && d.level === 'error')?.message ?? 'dropped';
      }
    } catch {
      /* the main conversion reports the error */
    }
    totals.push(kept);
  }
  return { targets, totals, rows: [...rows.values()] };
}

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const msg = ev.data;
  const reply = (r: WorkerReply) => (self as unknown as DedicatedWorkerGlobalScope).postMessage(r);
  try {
    const engine = await ready;
    if (msg.type === 'info')
      reply({ id: msg.id, ok: true, type: 'info', kind: engine.kind, version: engine.version, options: engine.options(), fallbackReason: engine.fallbackReason });
    else if (msg.type === 'convert') reply({ id: msg.id, ok: true, type: 'convert', result: await engine.convert(msg.req) });
    else reply({ id: msg.id, ok: true, type: 'matrix', result: await matrix(engine, msg.req) });
  } catch (e) {
    const code = e instanceof EngineError ? e.code : 'internal';
    reply({ id: msg.id, ok: false, code, message: e instanceof Error ? e.message : String(e), fatal: e instanceof EngineCrashed });
  }
};
