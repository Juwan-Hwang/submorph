import type { ConvertRequest, ConvertResult, Engine, EngineErrorCode, OptionSpec, TargetId } from './engine';

export interface MatrixResult {
  targets: TargetId[];
  /** Kept node count per target, same order as `targets`. */
  totals: number[];
  /** One row per node; a cell is null when kept, else the drop reason. */
  rows: { name: string; protocol: string; cells: (string | null)[] }[];
}

export type WorkerRequest =
  | { id: number; type: 'info' }
  | { id: number; type: 'convert'; req: ConvertRequest }
  | { id: number; type: 'matrix'; req: Omit<ConvertRequest, 'target'> };

export type WorkerReply =
  | { id: number; ok: true; type: 'info'; kind: Engine['kind']; version: string; options: OptionSpec[] }
  | { id: number; ok: true; type: 'convert'; result: ConvertResult }
  | { id: number; ok: true; type: 'matrix'; result: MatrixResult }
  | { id: number; ok: false; code: EngineErrorCode; message: string };
