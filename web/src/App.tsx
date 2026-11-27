import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Play,
  Repeat,
  ShieldCheck,
  Square,
  XCircle,
} from 'lucide-react';
import { OutputTabs } from './components/OutputTabs';
import { PolicyPanel } from './components/PolicyPanel';
import { TelemetryBar } from './components/TelemetryBar';
import { WorkloadSelector } from './components/WorkloadSelector';
import {
  ActiveRunHandle,
  RunTarget,
  fetchHealth,
  fetchPresets,
  runDeterminismCheck,
  startSandboxRun,
} from './lib/sandboxClient';
import {
  ExecutionReport,
  ExecutionStatus,
  HealthResponse,
  PolicySpec,
  PresetMetadata,
  ReplayVerificationResult,
  TraceEvent,
  VfsDiff,
  createDefaultPolicy,
} from './types/sandbox';

export function App(): React.ReactElement {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [presets, setPresets] = useState<PresetMetadata[]>([]);
  const [target, setTarget] = useState<RunTarget | null>(null);
  const [policy, setPolicy] = useState<PolicySpec>(() => createDefaultPolicy());
  const [running, setRunning] = useState(false);

  const [stdout, setStdout] = useState('');
  const [stderr, setStderr] = useState('');
  const [traceEvents, setTraceEvents] = useState<TraceEvent[]>([]);
  const [droppedTraceEvents, setDroppedTraceEvents] = useState(0);
  const [vfsDiff, setVfsDiff] = useState<VfsDiff | null>(null);
  const [report, setReport] = useState<ExecutionReport | null>(null);
  const [status, setStatus] = useState<ExecutionStatus | null>(null);
  const [coldStartUs, setColdStartUs] = useState<number | null>(null);
  const [execMs, setExecMs] = useState<number | null>(null);
  const [fuelUsed, setFuelUsed] = useState<number | null>(null);
  const [peakMemKb, setPeakMemKb] = useState<number | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [replayVerify, setReplayVerify] = useState<ReplayVerificationResult | null>(null);

  const activeRunRef = useRef<ActiveRunHandle | null>(null);

  useEffect(() => {
    void fetchHealth()
      .then(setHealth)
      .catch(() => setHealth(null));
    void fetchPresets()
      .then((list) => {
        setPresets(list);
        if (list.length > 0) {
          setTarget({ kind: 'preset', presetId: list[0].id });
          setPolicy(structuredClone(list[0].default_policy));
        }
      })
      .catch((err) => {
        setErrorBanner(err instanceof Error ? err.message : 'Failed to load presets');
      });
  }, []);

  const resetOutput = () => {
    setStdout('');
    setStderr('');
    setTraceEvents([]);
    setDroppedTraceEvents(0);
    setVfsDiff(null);
    setReport(null);
    setStatus(null);
    setColdStartUs(null);
    setExecMs(null);
    setFuelUsed(null);
    setPeakMemKb(null);
    setErrorBanner(null);
    setReplayVerify(null);
  };

  const applyFinalReport = (rep: ExecutionReport) => {
    setReport(rep);
    setStatus(rep.status);
    setColdStartUs(rep.cold_start_us);
    setExecMs(rep.exec_ms);
    setFuelUsed(rep.fuel_used);
    setPeakMemKb(rep.peak_mem_kb);
    setStdout(rep.stdout);
    setStderr(rep.stderr);
    setTraceEvents(rep.trace_events);
    setDroppedTraceEvents(rep.dropped_trace_events);
    setVfsDiff(rep.vfs_diff);
  };

  const handleRun = async () => {
    if (!target || running) return;
    resetOutput();
    setRunning(true);

    const handle = startSandboxRun(target, policy, [], {
      onStdout: (chunk) => setStdout((prev) => prev + chunk),
      onStderr: (chunk) => setStderr((prev) => prev + chunk),
      onTrace: (ev) => setTraceEvents((prev) => [...prev, ev]),
      onMetrics: (m) => {
        setFuelUsed(m.fuel_used);
        setPeakMemKb(m.peak_mem_kb);
        setExecMs(m.elapsed_ms);
      },
      onVfsDiff: (diff) => setVfsDiff(diff),
    });

    activeRunRef.current = handle;

    try {
      const rep = await handle.promise;
      applyFinalReport(rep);
      void fetchHealth()
        .then(setHealth)
        .catch(() => {});
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Sandbox run failed');
    } finally {
      activeRunRef.current = null;
      setRunning(false);
    }
  };

  const handleCancel = () => {
    activeRunRef.current?.cancel();
  };

  const handleVerifyDeterminism = async () => {
    if (!target || running) return;
    resetOutput();
    setRunning(true);
    try {
      const res = await runDeterminismCheck(target, policy, []);
      applyFinalReport(res.second);
      setReplayVerify(res);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Determinism verification failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300">
              <ShieldCheck className="h-4.5 w-4.5" />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-slate-100">
                WASI Sandbox Micro-Runtime
              </h1>
              <p className="text-[11px] text-slate-400">
                Zero-Trust Capability Playground · Wasmtime 51 · WASI 0.2 / 0.3
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {health && (
              <div className="hidden items-center gap-2 rounded-md border border-slate-800 bg-slate-900/70 px-2.5 py-1 font-mono text-[11px] text-slate-300 sm:flex">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                <span>Wasmtime {health.wasmtime_version}</span>
                <span className="text-slate-600">|</span>
                <span>
                  Slots {health.available_slots}/{health.max_concurrency}
                </span>
              </div>
            )}

            {policy.replay.deterministic && (
              <button
                type="button"
                disabled={!target || running}
                onClick={() => void handleVerifyDeterminism()}
                className="inline-flex items-center gap-1.5 rounded-md border border-violet-500/40 bg-violet-500/15 px-3 py-1.5 text-xs font-medium text-violet-200 hover:bg-violet-500/25 disabled:opacity-40"
              >
                <Repeat className="h-3.5 w-3.5" />
                <span>Run Twice &amp; Verify Determinism</span>
              </button>
            )}

            {running ? (
              <button
                type="button"
                onClick={handleCancel}
                className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/50 bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/30"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                <span>Cancel</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={!target}
                onClick={() => void handleRun()}
                className="inline-flex items-center gap-1.5 rounded-md bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 shadow-sm shadow-cyan-500/20 hover:bg-cyan-400 disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                <span>Run Sandbox</span>
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main className="mx-auto grid max-w-[1600px] grid-cols-1 gap-4 p-4 lg:grid-cols-12">
        {/* Left Sidebar: Presets & Upload */}
        <aside className="rounded-xl border border-slate-800 bg-slate-900/35 p-3.5 lg:col-span-3">
          <WorkloadSelector
            presets={presets}
            selectedTarget={target}
            onSelectPreset={(preset) => {
              setTarget({ kind: 'preset', presetId: preset.id });
              setPolicy(structuredClone(preset.default_policy));
            }}
            onSelectUpload={(fileName, bytes) => {
              setTarget({ kind: 'upload', fileName, bytes });
            }}
          />
        </aside>

        {/* Center/Right: Telemetry + Output Tabs */}
        <section className="flex flex-col gap-3 lg:col-span-6">
          <TelemetryBar
            running={running}
            coldStartUs={coldStartUs}
            execMs={execMs}
            fuelUsed={fuelUsed}
            fuelLimit={policy.cpu.fuel_limit}
            peakMemKb={peakMemKb}
            status={status}
          />

          {replayVerify && (
            <div
              className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs ${
                replayVerify.matches
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                  : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
              }`}
            >
              {replayVerify.matches ? (
                <>
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  <span>
                    Bit-for-bit Deterministic Replay Verified across 2 runs (fuel{' '}
                    {replayVerify.first.fuel_used.toLocaleString()}, seed {policy.replay.seed}).
                  </span>
                </>
              ) : (
                <>
                  <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>Replay Mismatch: {replayVerify.mismatchReason}</span>
                </>
              )}
            </div>
          )}

          <OutputTabs
            stdout={stdout}
            stderr={stderr}
            status={status}
            errorBanner={errorBanner}
            traceEvents={traceEvents}
            droppedTraceEvents={droppedTraceEvents}
            vfsDiff={vfsDiff}
            report={report}
          />
        </section>

        {/* Right Sidebar: Capability Policy Controls */}
        <aside className="rounded-xl border border-slate-800 bg-slate-900/35 p-3.5 lg:col-span-3">
          <PolicyPanel policy={policy} onChange={setPolicy} />
        </aside>
      </main>
    </div>
  );
}

export default App;
