import React, { useMemo, useState } from 'react';
import {
  AlertOctagon,
  FileDiff,
  FolderPlus,
  Search,
  Terminal,
  Trash2,
  FileEdit,
} from 'lucide-react';
import {
  Decision,
  DiffEntry,
  ExecutionReport,
  ExecutionStatus,
  TraceEvent,
  VfsDiff,
} from '../types/sandbox';

export type OutputTabId = 'console' | 'trace' | 'vfs_diff';

interface OutputTabsProps {
  stdout: string;
  stderr: string;
  status: ExecutionStatus | null;
  errorBanner: string | null;
  traceEvents: TraceEvent[];
  droppedTraceEvents: number;
  vfsDiff: VfsDiff | null;
  report: ExecutionReport | null;
}

export const OutputTabs: React.FC<OutputTabsProps> = ({
  stdout,
  stderr,
  status,
  errorBanner,
  traceEvents,
  droppedTraceEvents,
  vfsDiff,
}) => {
  const [activeTab, setActiveTab] = useState<OutputTabId>('console');
  const [decisionFilter, setDecisionFilter] = useState<'all' | Decision>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedPaths, setExpandedPaths] = useState<Record<string, boolean>>({});

  const deniedCount = useMemo(
    () => traceEvents.filter((ev) => ev.decision === 'denied').length,
    [traceEvents]
  );

  const filteredTrace = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return traceEvents.filter((ev) => {
      if (decisionFilter !== 'all' && ev.decision !== decisionFilter) return false;
      if (categoryFilter !== 'all' && ev.category !== categoryFilter) return false;
      if (q) {
        const hay = `${ev.op} ${ev.target} ${ev.matched_rule ?? ''} ${ev.category}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [traceEvents, decisionFilter, categoryFilter, searchQuery]);

  const toggleExpand = (path: string) => {
    setExpandedPaths((prev) => ({ ...prev, [path]: !prev[path] }));
  };

  const renderDiffEntry = (entry: DiffEntry) => {
    if (entry.change === 'created') {
      return (
        <div
          key={`c:${entry.path}`}
          className="rounded-lg border border-emerald-500/25 bg-emerald-950/15 p-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono text-xs text-emerald-300">
              <FolderPlus className="h-3.5 w-3.5 shrink-0" />
              <span>{entry.path}</span>
            </div>
            <div className="flex items-center gap-2 font-mono text-[11px] text-emerald-400">
              <span>+{entry.size_bytes} B</span>
              {entry.preview !== null && (
                <button
                  type="button"
                  onClick={() => toggleExpand(entry.path)}
                  className="rounded border border-emerald-500/30 px-1.5 py-0.5 text-[10px] hover:bg-emerald-500/15"
                >
                  {expandedPaths[entry.path] ? 'Hide' : 'Preview'}
                </button>
              )}
            </div>
          </div>
          {expandedPaths[entry.path] && entry.preview !== null && (
            <pre className="mt-2 overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
              {entry.preview}
            </pre>
          )}
        </div>
      );
    }

    if (entry.change === 'modified') {
      const sign = entry.byte_delta >= 0 ? '+' : '';
      return (
        <div
          key={`m:${entry.path}`}
          className="rounded-lg border border-amber-500/25 bg-amber-950/15 p-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono text-xs text-amber-300">
              <FileEdit className="h-3.5 w-3.5 shrink-0" />
              <span>{entry.path}</span>
            </div>
            <div className="flex items-center gap-2 font-mono text-[11px] text-amber-300">
              <span>
                {sign}
                {entry.byte_delta} B ({entry.new_size_bytes} B)
              </span>
              {entry.preview !== null && (
                <button
                  type="button"
                  onClick={() => toggleExpand(entry.path)}
                  className="rounded border border-amber-500/30 px-1.5 py-0.5 text-[10px] hover:bg-amber-500/15"
                >
                  {expandedPaths[entry.path] ? 'Hide' : 'Preview'}
                </button>
              )}
            </div>
          </div>
          {expandedPaths[entry.path] && entry.preview !== null && (
            <pre className="mt-2 overflow-x-auto rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
              {entry.preview}
            </pre>
          )}
        </div>
      );
    }

    return (
      <div
        key={`d:${entry.path}`}
        className="rounded-lg border border-rose-500/25 bg-rose-950/15 p-3"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-mono text-xs text-rose-300 line-through">
            <Trash2 className="h-3.5 w-3.5 shrink-0" />
            <span>{entry.path}</span>
          </div>
          <span className="font-mono text-[11px] text-rose-400">
            -{entry.old_size_bytes} B
          </span>
        </div>
      </div>
    );
  };

  return (
    <div className="flex min-h-[460px] flex-1 flex-col rounded-lg border border-slate-800 bg-slate-900/60">
      {/* Tab Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-3 pt-2">
        <div className="flex gap-1">
          <button
            type="button"
            onClick={() => setActiveTab('console')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition ${
              activeTab === 'console'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            <span>Console</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('trace')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition ${
              activeTab === 'trace'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <AlertOctagon className="h-3.5 w-3.5" />
            <span>Hostcall Trace</span>
            <span className="rounded bg-slate-800 px-1.5 py-0.2 font-mono text-[10px] text-slate-300">
              {traceEvents.length}
            </span>
            {deniedCount > 0 && (
              <span className="rounded bg-rose-500/20 px-1.5 py-0.2 font-mono text-[10px] text-rose-300">
                {deniedCount} denied
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('vfs_diff')}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-xs font-medium transition ${
              activeTab === 'vfs_diff'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileDiff className="h-3.5 w-3.5" />
            <span>VFS Diff</span>
            {vfsDiff && vfsDiff.entries.length > 0 && (
              <span className="rounded bg-emerald-500/20 px-1.5 py-0.2 font-mono text-[10px] text-emerald-300">
                {vfsDiff.entries.length}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-auto p-3">
        {activeTab === 'console' && (
          <div className="space-y-3">
            {errorBanner && (
              <div className="rounded-md border border-rose-500/40 bg-rose-950/40 p-2.5 text-xs text-rose-200">
                <strong>Request Error:</strong> {errorBanner}
              </div>
            )}
            {status?.type === 'trapped' && (
              <div className="rounded-md border border-amber-500/40 bg-amber-950/30 p-2.5 text-xs text-amber-200">
                <strong>Sandbox Trap:</strong>{' '}
                <code className="font-mono">{status.value.kind}</code>
                {'detail' in status.value && status.value.detail
                  ? ` — ${status.value.detail}`
                  : ''}
              </div>
            )}
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed">
              {stdout ? (
                <pre className="whitespace-pre-wrap break-words text-slate-100">{stdout}</pre>
              ) : (
                <span className="text-slate-500">
                  No stdout captured yet. Select a workload or upload `.wasm` and click Run.
                </span>
              )}
              {stderr && (
                <div className="mt-3 border-t border-slate-800 pt-2">
                  <div className="mb-1 text-[10px] font-semibold tracking-wider text-rose-400 uppercase">
                    stderr
                  </div>
                  <pre className="whitespace-pre-wrap break-words text-rose-300">{stderr}</pre>
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'trace' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {(['all', 'allowed', 'denied'] as const).map((dec) => (
                  <button
                    key={dec}
                    type="button"
                    onClick={() => setDecisionFilter(dec)}
                    className={`rounded px-2 py-1 text-[11px] font-medium capitalize transition ${
                      decisionFilter === dec
                        ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/50'
                        : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {dec}
                  </button>
                ))}
                <select
                  aria-label="Filter trace category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="rounded border border-slate-800 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="all">All categories</option>
                  <option value="lifecycle">lifecycle</option>
                  <option value="filesystem">filesystem</option>
                  <option value="http">http</option>
                  <option value="clock">clock</option>
                  <option value="random">random</option>
                  <option value="resource">resource</option>
                  <option value="trap">trap</option>
                </select>
              </div>
              <div className="relative">
                <Search className="pointer-events-none absolute top-1.5 left-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  placeholder="Search op, target, rule..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="rounded border border-slate-800 bg-slate-950 py-1 pr-2 pl-7 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            {droppedTraceEvents > 0 && (
              <p className="text-[11px] text-amber-300">
                Note: {droppedTraceEvents.toLocaleString()} excess trace events dropped at cap.
              </p>
            )}

            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/90 text-[11px] text-slate-400 uppercase">
                  <tr>
                    <th className="px-2.5 py-2">+µs</th>
                    <th className="px-2.5 py-2">Category</th>
                    <th className="px-2.5 py-2">Operation</th>
                    <th className="px-2.5 py-2">Target</th>
                    <th className="px-2.5 py-2">Verdict</th>
                    <th className="px-2.5 py-2">Rule</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono text-[11px]">
                  {filteredTrace.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-6 text-center text-slate-500">
                        No trace events match current filters.
                      </td>
                    </tr>
                  ) : (
                    filteredTrace.map((ev) => (
                      <tr key={ev.seq} className="hover:bg-slate-800/30">
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-slate-400">
                          +{ev.offset_us}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-sky-300">
                          {ev.category}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-slate-200">{ev.op}</td>
                        <td className="max-w-[260px] truncate px-2.5 py-1.5 text-slate-300">
                          {ev.target}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                              ev.decision === 'allowed'
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : 'bg-rose-500/20 text-rose-300'
                            }`}
                          >
                            {ev.decision}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-slate-400">
                          {ev.matched_rule ?? '—'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'vfs_diff' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-emerald-300">
                +{vfsDiff?.created_count ?? 0} created
              </span>
              <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-amber-300">
                ~{vfsDiff?.modified_count ?? 0} modified
              </span>
              <span className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-rose-300">
                -{vfsDiff?.deleted_count ?? 0} deleted
              </span>
              <span className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-slate-300">
                net Δ {(vfsDiff?.net_byte_delta ?? 0) >= 0 ? '+' : ''}
                {vfsDiff?.net_byte_delta ?? 0} B
              </span>
            </div>

            {!vfsDiff || vfsDiff.entries.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-6 text-center text-xs text-slate-500">
                No CoW filesystem mutations recorded for this run.
              </div>
            ) : (
              <div className="space-y-2">{vfsDiff.entries.map(renderDiffEntry)}</div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
