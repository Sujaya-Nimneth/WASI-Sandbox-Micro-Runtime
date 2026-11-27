import React, { useEffect, useState } from 'react';
import { ChevronDown, ChevronRight, Lock, Plus, SlidersHorizontal, X } from 'lucide-react';
import { PolicySpec, SERVER_LIMITS, VfsMode } from '../types/sandbox';

interface PolicyPanelProps {
  policy: PolicySpec;
  onChange: (next: PolicySpec) => void;
}

const MIN_FUEL = 10_000;
const MAX_FUEL = SERVER_LIMITS.MAX_FUEL_LIMIT;

function fuelToSlider(fuel: number): number {
  const clamped = Math.max(MIN_FUEL, Math.min(MAX_FUEL, fuel));
  const minLog = Math.log10(MIN_FUEL);
  const maxLog = Math.log10(MAX_FUEL);
  return Math.round(((Math.log10(clamped) - minLog) / (maxLog - minLog)) * 1000);
}

function sliderToFuel(val: number): number {
  const minLog = Math.log10(MIN_FUEL);
  const maxLog = Math.log10(MAX_FUEL);
  const ratio = Math.max(0, Math.min(1000, val)) / 1000;
  return Math.round(10 ** (minLog + ratio * (maxLog - minLog)));
}

export const PolicyPanel: React.FC<PolicyPanelProps> = ({ policy, onChange }) => {
  const [domainInput, setDomainInput] = useState('');
  const [showRawJson, setShowRawJson] = useState(false);
  const [rawText, setRawText] = useState(() => JSON.stringify(policy, null, 2));
  const [rawError, setRawError] = useState<string | null>(null);

  useEffect(() => {
    setRawText(JSON.stringify(policy, null, 2));
    setRawError(null);
  }, [policy]);

  const updateFuel = (fuel: number) => {
    const clamped = Math.max(1, Math.min(MAX_FUEL, Math.floor(fuel || 1)));
    onChange({
      ...policy,
      cpu: { ...policy.cpu, fuel_limit: clamped },
    });
  };

  const updateTimeout = (ms: number) => {
    const clamped = Math.max(50, Math.min(SERVER_LIMITS.MAX_WALL_TIMEOUT_MS, Math.floor(ms || 50)));
    onChange({
      ...policy,
      cpu: { ...policy.cpu, wall_timeout_ms: clamped },
    });
  };

  const updateMemoryMb = (mb: number) => {
    const clampedMb = Math.max(1, Math.min(SERVER_LIMITS.MAX_LINEAR_MEMORY_MB, Math.floor(mb || 1)));
    onChange({
      ...policy,
      memory: {
        ...policy.memory,
        max_linear_memory_bytes: clampedMb * 1024 * 1024,
      },
    });
  };

  const updateVfsMode = (mode: VfsMode) => {
    onChange({
      ...policy,
      vfs: {
        ...policy.vfs,
        mode,
        base_fixture:
          mode === 'disabled' ? policy.vfs.base_fixture : policy.vfs.base_fixture ?? 'playground',
      },
    });
  };

  const updateVfsQuotaKb = (kb: number) => {
    const clampedKb = Math.max(0, Math.min(SERVER_LIMITS.MAX_VFS_QUOTA_KB, Math.floor(kb || 0)));
    onChange({
      ...policy,
      vfs: {
        ...policy.vfs,
        quota_bytes: clampedKb * 1024,
      },
    });
  };

  const addDomain = () => {
    const domain = domainInput.trim().toLowerCase();
    if (!domain) return;
    if (!policy.http.allowed_domains.includes(domain)) {
      onChange({
        ...policy,
        http: {
          ...policy.http,
          allowed_domains: [...policy.http.allowed_domains, domain],
        },
      });
    }
    setDomainInput('');
  };

  const removeDomain = (domain: string) => {
    onChange({
      ...policy,
      http: {
        ...policy.http,
        allowed_domains: policy.http.allowed_domains.filter((d) => d !== domain),
      },
    });
  };

  const handleRawJsonChange = (text: string) => {
    setRawText(text);
    try {
      const parsed = JSON.parse(text) as PolicySpec;
      if (!parsed.cpu || !parsed.memory || !parsed.vfs || !parsed.http || !parsed.replay) {
        setRawError('PolicySpec must include cpu, memory, vfs, http, and replay sections.');
        return;
      }
      setRawError(null);
      onChange(parsed);
    } catch (err) {
      setRawError(err instanceof Error ? err.message : 'Invalid JSON');
    }
  };

  const memoryMb = Math.max(1, Math.round(policy.memory.max_linear_memory_bytes / (1024 * 1024)));
  const vfsQuotaKb = Math.round(policy.vfs.quota_bytes / 1024);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-1.5 text-[11px] font-semibold tracking-wider text-slate-300 uppercase">
          <SlidersHorizontal className="h-3.5 w-3.5 text-cyan-400" />
          <span>Capability PolicySpec</span>
        </div>
        <span className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 border border-emerald-500/30">
          <Lock className="h-2.5 w-2.5" />
          Zero-Trust Default
        </span>
      </div>

      {/* Fuel Limit */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor="policy-fuel-input" className="text-xs font-medium text-slate-200">
            Fuel Limit
          </label>
          <input
            id="policy-fuel-input"
            type="number"
            min={1}
            max={MAX_FUEL}
            value={policy.cpu.fuel_limit}
            onChange={(e) => updateFuel(Number(e.target.value))}
            className="w-32 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-right font-mono text-xs text-cyan-300 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <input
          aria-label="Fuel Limit Slider"
          type="range"
          min={0}
          max={1000}
          value={fuelToSlider(policy.cpu.fuel_limit)}
          onChange={(e) => updateFuel(sliderToFuel(Number(e.target.value)))}
          className="w-full accent-cyan-400"
        />

        <div className="grid grid-cols-2 gap-2 pt-1">
          <div>
            <label htmlFor="policy-timeout-ms" className="block text-[11px] text-slate-400">
              Timeout (ms)
            </label>
            <input
              id="policy-timeout-ms"
              type="number"
              min={50}
              max={SERVER_LIMITS.MAX_WALL_TIMEOUT_MS}
              value={policy.cpu.wall_timeout_ms}
              onChange={(e) => updateTimeout(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="policy-memory-mb" className="block text-[11px] text-slate-400">
              Max Memory (MB)
            </label>
            <input
              id="policy-memory-mb"
              type="number"
              min={1}
              max={SERVER_LIMITS.MAX_LINEAR_MEMORY_MB}
              value={memoryMb}
              onChange={(e) => updateMemoryMb(Number(e.target.value))}
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* VFS Controls */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 space-y-2.5">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-slate-200">In-Memory VFS</span>
          <span className="font-mono text-[10px] text-slate-500">Zero Host Mounts</span>
        </div>
        <div className="grid grid-cols-3 gap-1">
          {(['disabled', 'read_only', 'copy_on_write'] as VfsMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => updateVfsMode(mode)}
              className={`rounded px-2 py-1 text-[11px] font-medium transition ${
                policy.vfs.mode === mode
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/60'
                  : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              {mode === 'disabled' ? 'Disabled' : mode === 'read_only' ? 'Read-Only' : 'CoW'}
            </button>
          ))}
        </div>
        <div>
          <label htmlFor="policy-vfs-quota-kb" className="block text-[11px] text-slate-400">
            VFS Quota (KB)
          </label>
          <input
            id="policy-vfs-quota-kb"
            type="number"
            min={0}
            max={SERVER_LIMITS.MAX_VFS_QUOTA_KB}
            disabled={policy.vfs.mode === 'disabled'}
            value={vfsQuotaKb}
            onChange={(e) => updateVfsQuotaKb(Number(e.target.value))}
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Deterministic Replay */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <label htmlFor="policy-replay-toggle" className="text-xs font-medium text-slate-200">
            Deterministic Replay Mode
          </label>
          <input
            id="policy-replay-toggle"
            type="checkbox"
            checked={policy.replay.deterministic}
            onChange={(e) =>
              onChange({
                ...policy,
                replay: { ...policy.replay, deterministic: e.target.checked },
              })
            }
            className="h-4 w-4 accent-cyan-400"
          />
        </div>
        <div>
          <label htmlFor="policy-replay-seed" className="block text-[11px] text-slate-400">
            PRNG Seed (u64)
          </label>
          <input
            id="policy-replay-seed"
            type="number"
            min={0}
            disabled={!policy.replay.deterministic}
            value={policy.replay.seed}
            onChange={(e) =>
              onChange({
                ...policy,
                replay: {
                  ...policy.replay,
                  seed: Math.max(0, Math.floor(Number(e.target.value) || 0)),
                },
              })
            }
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* HTTP Egress & SSRF Guard */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 space-y-2.5">
        <div className="flex items-center justify-between">
          <label htmlFor="policy-http-toggle" className="text-xs font-medium text-slate-200">
            HTTP Egress (`wasi:http`)
          </label>
          <input
            id="policy-http-toggle"
            type="checkbox"
            checked={policy.http.enabled}
            onChange={(e) =>
              onChange({
                ...policy,
                http: { ...policy.http, enabled: e.target.checked },
              })
            }
            className="h-4 w-4 accent-cyan-400"
          />
        </div>

        <div className="flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-950/30 px-2 py-1 text-[11px] text-emerald-300">
          <Lock className="h-3 w-3 shrink-0" />
          <span>SSRF Protection Locked On (Blocks Loopback / RFC1918 / IMDS)</span>
        </div>

        <div>
          <label htmlFor="policy-domain-input" className="block text-[11px] text-slate-400">
            Domain Allowlist
          </label>
          <div className="mt-1 flex gap-1.5">
            <input
              id="policy-domain-input"
              type="text"
              placeholder="e.g. httpbin.org"
              value={domainInput}
              disabled={!policy.http.enabled}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addDomain();
                }
              }}
              className="min-w-0 flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-100 disabled:opacity-40 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={!policy.http.enabled}
              onClick={addDomain}
              aria-label="Add allowed domain"
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </div>
          {policy.http.allowed_domains.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {policy.http.allowed_domains.map((domain) => (
                <span
                  key={domain}
                  className="inline-flex items-center gap-1 rounded bg-cyan-500/15 px-2 py-0.5 font-mono text-[11px] text-cyan-200 border border-cyan-500/30"
                >
                  {domain}
                  <button
                    type="button"
                    aria-label={`Remove ${domain}`}
                    onClick={() => removeDomain(domain)}
                    className="text-cyan-300 hover:text-white"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Collapsible Raw JSON */}
      <div className="rounded-lg border border-slate-800 bg-slate-900/50">
        <button
          type="button"
          onClick={() => setShowRawJson((prev) => !prev)}
          className="flex w-full items-center justify-between px-3 py-2 text-xs font-medium text-slate-300 hover:text-white"
        >
          <span>Raw PolicySpec JSON</span>
          {showRawJson ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
        {showRawJson && (
          <div className="border-t border-slate-800 p-2.5 space-y-1.5">
            <textarea
              aria-label="Raw PolicySpec JSON"
              rows={12}
              value={rawText}
              onChange={(e) => handleRawJsonChange(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] leading-relaxed text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
            {rawError && <p className="text-[11px] text-rose-400">{rawError}</p>}
          </div>
        )}
      </div>
    </div>
  );
};
