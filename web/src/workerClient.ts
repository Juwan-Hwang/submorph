/**
 * Promise wrapper around the conversion worker.
 */
import { EngineError, type ConvertRequest, type ConvertResult, type Engine, type OptionSpec } from './engine';
import type { MatrixResult, WorkerReply, WorkerRequest } from './workerProtocol';

type Pending = { resolve: (r: WorkerReply) => void };
type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

export class EngineClient {
  private worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
  private seq = 0;
  private pending = new Map<number, Pending>();

  constructor() {
    this.worker.onmessage = (ev: MessageEvent<WorkerReply>) => {
      const p = this.pending.get(ev.data.id);
      this.pending.delete(ev.data.id);
      p?.resolve(ev.data);
    };
  }

  private async call(msg: DistributiveOmit<WorkerRequest, 'id'>): Promise<WorkerReply> {
    const id = ++this.seq;
    const reply = await new Promise<WorkerReply>((resolve) => {
      this.pending.set(id, { resolve });
      this.worker.postMessage({ ...msg, id } as WorkerRequest);
    });
    if (!reply.ok) throw new EngineError(reply.code, reply.message);
    return reply;
  }

  async info(): Promise<{ kind: Engine['kind']; version: string; options: OptionSpec[] }> {
    const r = await this.call({ type: 'info' });
    if (r.ok && r.type === 'info') return r;
    throw new EngineError('internal', 'bad reply');
  }

  async convert(req: ConvertRequest): Promise<ConvertResult> {
    const r = await this.call({ type: 'convert', req });
    if (r.ok && r.type === 'convert') return r.result;
    throw new EngineError('internal', 'bad reply');
  }

  async matrix(req: Omit<ConvertRequest, 'target'>): Promise<MatrixResult> {
    const r = await this.call({ type: 'matrix', req });
    if (r.ok && r.type === 'matrix') return r.result;
    throw new EngineError('internal', 'bad reply');
  }
}
