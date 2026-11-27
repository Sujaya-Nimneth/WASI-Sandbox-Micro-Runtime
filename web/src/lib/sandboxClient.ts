import {
  ExecutionReport,
  HealthResponse,
  PolicySpec,
  PresetMetadata,
  ReplayVerificationResult,
  SERVER_LIMITS,
  StreamChunk,
  TraceEvent,
  VfsDiff,
} from '../types/sandbox';

export interface WasmValidationResult {
  valid: boolean;
  error?: string;
}

const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d] as const;

export function validateWasmBytes(bytes: Uint8Array): WasmValidationResult {
  if (bytes.byteLength === 0) {
    return { valid: false, error: 'Uploaded file is empty (0 bytes).' };
  }
  if (bytes.byteLength > SERVER_LIMITS.MAX_UPLOAD_BYTES) {
    const mb = (bytes.byteLength / (1024 * 1024)).toFixed(2);
    return {
      valid: false,
      error: `File size ${mb} MiB exceeds hard 5 MiB (5,242,880 byte) upload ceiling.`,
    };
  }
  if (
    bytes.byteLength < 8 ||
    bytes[0] !== WASM_MAGIC[0] ||
    bytes[1] !== WASM_MAGIC[1] ||
    bytes[2] !== WASM_MAGIC[2] ||
    bytes[3] !== WASM_MAGIC[3]
  ) {
    return {
      valid: false,
      error: 'Invalid WebAssembly binary: missing \\0asm (0x00 0x61 0x73 0x6d) magic header.',
    };
  }
  return { valid: true };
}

export async function validateWasmFile(file: File): Promise<
  | { valid: true; bytes: Uint8Array }
  | { valid: false; error: string }
> {
  if (file.size === 0) {
    return { valid: false, error: 'Uploaded file is empty (0 bytes).' };
  }
  if (file.size > SERVER_LIMITS.MAX_UPLOAD_BYTES) {
    const mb = (file.size / (1024 * 1024)).toFixed(2);
    return {
      valid: false,
      error: `File size ${mb} MiB exceeds hard 5 MiB (5,242,880 byte) upload ceiling.`,
    };
  }
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const res = validateWasmBytes(bytes);
  if (!res.valid) {
    return { valid: false, error: res.error ?? 'Invalid .wasm binary.' };
  }
  return { valid: true, bytes };
}

export function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export interface StreamHandlers {
  onStarted?: (runId: string) => void;
  onStdout?: (text: string) => void;
  onStderr?: (text: string) => void;
  onTrace?: (event: TraceEvent) => void;
  onMetrics?: (metrics: { fuel_used: number; peak_mem_kb: number; elapsed_ms: number }) => void;
  onVfsDiff?: (diff: VfsDiff) => void;
}

export type RunTarget =
  | { kind: 'preset'; presetId: string }
  | { kind: 'upload'; fileName: string; bytes: Uint8Array };

export interface ActiveRunHandle {
  cancel: () => void;
  promise: Promise<ExecutionReport>;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch('/api/v1/health');
  if (!res.ok) {
    throw new Error(`Health check failed (${res.status})`);
  }
  return (await res.json()) as HealthResponse;
}

export async function fetchPresets(): Promise<PresetMetadata[]> {
  const res = await fetch('/api/v1/presets');
  if (!res.ok) {
    throw new Error(`Failed to fetch presets (${res.status})`);
  }
  const data = (await res.json()) as { presets: PresetMetadata[] };
  return data.presets;
}

function dispatchChunk(chunk: StreamChunk, handlers: StreamHandlers): void {
  switch (chunk.event) {
    case 'stdout':
      handlers.onStdout?.(chunk.data);
      break;
    case 'stderr':
      handlers.onStderr?.(chunk.data);
      break;
    case 'trace':
      handlers.onTrace?.(chunk.data);
      break;
    case 'metrics':
      handlers.onMetrics?.(chunk.data);
      break;
    case 'vfs_diff':
      handlers.onVfsDiff?.(chunk.data);
      break;
  }
}

export function startSandboxRun(
  target: RunTarget,
  policy: PolicySpec,
  args: string[],
  handlers: StreamHandlers
): ActiveRunHandle {
  let cancelled = false;
  let activeRunId: string | null = null;
  let wsRef: WebSocket | null = null;
  let esRef: EventSource | null = null;

  const cancel = (): void => {
    cancelled = true;
    if (wsRef && wsRef.readyState === WebSocket.OPEN && activeRunId) {
      wsRef.send(JSON.stringify({ type: 'cancel', run_id: activeRunId }));
    }
    if (esRef) {
      esRef.close();
      esRef = null;
    }
  };

  const runViaSse = async (): Promise<ExecutionReport> => {
    let response: Response;
    if (target.kind === 'preset') {
      response = await fetch('/api/v1/runs?stream=true', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ preset_id: target.presetId, policy, args }),
      });
    } else {
      const check = validateWasmBytes(target.bytes);
      if (!check.valid) {
        throw new Error(check.error);
      }
      const form = new FormData();
      const copy = new Uint8Array(target.bytes);
      form.append('wasm', new Blob([copy], { type: 'application/wasm' }), target.fileName);
      form.append('policy', JSON.stringify(policy));
      form.append('args', JSON.stringify(args));
      response = await fetch('/api/v1/runs?stream=true', {
        method: 'POST',
        body: form,
      });
    }

    if (!response.ok) {
      let msg = `Request failed (${response.status})`;
      try {
        const errBody = (await response.json()) as { message?: string };
        if (errBody.message) msg = errBody.message;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(msg);
    }

    const startPayload = (await response.json()) as { run_id: string; stream_url: string };
    activeRunId = startPayload.run_id;
    handlers.onStarted?.(startPayload.run_id);

    if (cancelled) {
      throw new Error('Cancelled before stream opened');
    }

    return await new Promise<ExecutionReport>((resolve, reject) => {
      const es = new EventSource(startPayload.stream_url);
      esRef = es;

      es.addEventListener('stdout', (ev) => {
        const d = JSON.parse((ev as MessageEvent).data) as { text: string };
        handlers.onStdout?.(d.text);
      });
      es.addEventListener('stderr', (ev) => {
        const d = JSON.parse((ev as MessageEvent).data) as { text: string };
        handlers.onStderr?.(d.text);
      });
      es.addEventListener('trace', (ev) => {
        const d = JSON.parse((ev as MessageEvent).data) as TraceEvent;
        handlers.onTrace?.(d);
      });
      es.addEventListener('metrics', (ev) => {
        const d = JSON.parse((ev as MessageEvent).data) as {
          fuel_used: number;
          peak_mem_kb: number;
          elapsed_ms: number;
        };
        handlers.onMetrics?.(d);
      });
      es.addEventListener('vfs_diff', (ev) => {
        const d = JSON.parse((ev as MessageEvent).data) as VfsDiff;
        handlers.onVfsDiff?.(d);
      });
      es.addEventListener('complete', (ev) => {
        const report = JSON.parse((ev as MessageEvent).data) as ExecutionReport;
        es.close();
        esRef = null;
        resolve(report);
      });
      es.addEventListener('error', (ev) => {
        es.close();
        esRef = null;
        if (ev instanceof MessageEvent && ev.data) {
          const parsed = JSON.parse(ev.data) as { message?: string };
          reject(new Error(parsed.message ?? 'SSE execution error'));
        } else {
          reject(new Error('Stream connection interrupted'));
        }
      });
    });
  };

  const promise = new Promise<ExecutionReport>((resolve, reject) => {
    if (typeof WebSocket === 'undefined') {
      runViaSse().then(resolve, reject);
      return;
    }

    if (target.kind === 'upload') {
      const check = validateWasmBytes(target.bytes);
      if (!check.valid) {
        reject(new Error(check.error));
        return;
      }
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/v1/ws`;
    let settled = false;
    let opened = false;

    const ws = new WebSocket(wsUrl);
    wsRef = ws;

    ws.onopen = () => {
      opened = true;
      if (cancelled) {
        ws.close();
        return;
      }
      const cmd =
        target.kind === 'preset'
          ? {
              type: 'run_preset',
              preset_id: target.presetId,
              policy,
              args,
            }
          : {
              type: 'run_upload',
              wasm_base64: uint8ArrayToBase64(target.bytes),
              policy,
              args,
            };
      ws.send(JSON.stringify(cmd));
    };

    ws.onmessage = (event) => {
      const msg = JSON.parse(String(event.data)) as
        | { type: 'started'; run_id: string }
        | { type: 'chunk'; chunk: StreamChunk }
        | { type: 'complete'; run_id: string; report: ExecutionReport }
        | { type: 'error'; run_id?: string; code: string; message: string };

      if (msg.type === 'started') {
        activeRunId = msg.run_id;
        handlers.onStarted?.(msg.run_id);
      } else if (msg.type === 'chunk') {
        dispatchChunk(msg.chunk, handlers);
      } else if (msg.type === 'complete') {
        settled = true;
        ws.close();
        resolve(msg.report);
      } else if (msg.type === 'error') {
        settled = true;
        ws.close();
        reject(new Error(msg.message));
      }
    };

    ws.onerror = () => {
      if (!opened && !settled) {
        settled = true;
        ws.close();
        runViaSse().then(resolve, reject);
      }
    };

    ws.onclose = () => {
      if (!settled) {
        settled = true;
        if (!opened) {
          runViaSse().then(resolve, reject);
        } else {
          reject(new Error('WebSocket closed before execution finished'));
        }
      }
    };
  });

  return { cancel, promise };
}

export async function runDeterminismCheck(
  target: RunTarget,
  policy: PolicySpec,
  args: string[]
): Promise<ReplayVerificationResult> {
  const first = await startSandboxRun(target, policy, args, {}).promise;
  const second = await startSandboxRun(target, policy, args, {}).promise;

  if (first.stdout !== second.stdout) {
    return {
      matches: false,
      first,
      second,
      mismatchReason: 'stdout differs between replay runs',
    };
  }
  if (first.fuel_used !== second.fuel_used) {
    return {
      matches: false,
      first,
      second,
      mismatchReason: `fuel_used differs (${first.fuel_used} vs ${second.fuel_used})`,
    };
  }
  if (JSON.stringify(first.vfs_diff) !== JSON.stringify(second.vfs_diff)) {
    return {
      matches: false,
      first,
      second,
      mismatchReason: 'vfs_diff differs between replay runs',
    };
  }
  return { matches: true, first, second };
}
