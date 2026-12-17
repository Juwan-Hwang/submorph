import type { ConvertRequest, ConvertResult, Engine, EngineErrorCode, MatrixResult, OptionSpec } from './engine';

export type { MatrixResult };

export type WorkerRequest =
  | { id: number; type: 'info' }
  | { id: number; type: 'convert'; req: ConvertRequest }
  | { id: number; type: 'matrix'; req: Omit<ConvertRequest, 'target'> };

export type WorkerReply =
  | { id: number; ok: true; type: 'info'; kind: Engine['kind']; version: string; options: OptionSpec[]; fallbackReason?: string }
  | { id: number; ok: true; type: 'convert'; result: ConvertResult }
  | { id: number; ok: true; type: 'matrix'; result: MatrixResult }
  | { id: number; ok: false; code: EngineErrorCode; message: string; /** The engine is unusable; restart the worker. */ fatal?: boolean };
