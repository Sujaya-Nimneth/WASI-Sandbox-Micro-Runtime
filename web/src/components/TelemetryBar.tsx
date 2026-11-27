import React from 'react';
import { Activity, Clock, Cpu, HardDrive, Zap } from 'lucide-react';
import { ExecutionStatus } from '../types/sandbox';

interface TelemetryBarProps {
  running: boolean;
  coldStartUs: number | null;
  execMs: number | null;
  fuelUsed: number | null;
  fuelLimit: number;
  peakMemKb: number | null;
  status: ExecutionStatus | null;
}

function formatStatusPill(running: boolean, status: ExecutionStatus | null) {
  if (running) {
    return {
      label: 'RUNNING',
      classes: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300 animate-pulse',
    };
  }
  if (!status) {
    return {
      label: 'READY',
      classes: 'border-slate-700 bg-slate-800/70 text-slate-400',
    };
  }
  if (status.type === 'exited') {
    if (status.value === 0) {
      return {
        label: 'EXITED 0',
        classes: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
      };
    }
    return {
      label: `EXITED ${status.value}`,
      classes: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    };
  }

  switch (status.value.kind) {
    case 'out_of_fuel':
      return {
        label: 'OUT OF FUEL',
        classes: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      };
    case 'timeout':
      return {
        label: 'TIMEOUT',
        classes: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      };
    case 'memory_limit_exceeded':
      return {
        label: 'MEMORY CAP',
        classes: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      };
    case 'cancelled':
      return {
        label: 'CANCELLED',
        classes: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      };
    default:
      return {
        label: `TRAPPED (${status.value.kind.toUpperCase()})`,
        classes: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      };
  }
}

export const TelemetryBar: React.FC<TelemetryBarProps> = ({
  running,
  coldStartUs,
  execMs,
  fuelUsed,
  fuelLimit,
  peakMemKb,
  status,
}) => {
  const pill = formatStatusPill(running, status);
  const fuelPct =
    fuelUsed !== null && fuelLimit > 0
      ? Math.min(100, Math.round((fuelUsed / fuelLimit) * 100))
      : 0;

  return (
    <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-5">
      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>cold_start_us</span>
          <Zap className="h-3.5 w-3.5 text-cyan-400" />
        </div>
        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
          {coldStartUs !== null ? `${coldStartUs.toLocaleString()} µs` : '—'}
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>exec_ms</span>
          <Clock className="h-3.5 w-3.5 text-sky-400" />
        </div>
        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
          {execMs !== null ? `${execMs.toLocaleString()} ms` : '—'}
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>fuel_used</span>
          <Cpu className="h-3.5 w-3.5 text-violet-400" />
        </div>
        <div className="mt-1 flex items-baseline justify-between gap-2 font-mono text-lg font-semibold text-slate-100">
          <span className="truncate">
            {fuelUsed !== null ? fuelUsed.toLocaleString() : '—'}
          </span>
          {fuelUsed !== null && (
            <span className="text-[11px] font-normal text-slate-400">{fuelPct}%</span>
          )}
        </div>
        <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full transition-all ${
              fuelPct >= 95 ? 'bg-rose-500' : 'bg-violet-400'
            }`}
            style={{ width: `${fuelPct}%` }}
          />
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>peak_mem_kb</span>
          <HardDrive className="h-3.5 w-3.5 text-emerald-400" />
        </div>
        <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
          {peakMemKb !== null ? `${peakMemKb.toLocaleString()} KiB` : '—'}
        </div>
      </div>

      <div className="col-span-2 flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-900/70 p-3 lg:col-span-1">
        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>Status</span>
          <Activity className="h-3.5 w-3.5 text-slate-400" />
        </div>
        <div className="mt-1.5">
          <span
            data-testid="status-pill"
            className={`inline-flex items-center rounded-md border px-2.5 py-1 font-mono text-xs font-semibold ${pill.classes}`}
          >
            {pill.label}
          </span>
        </div>
      </div>
    </div>
  );
};
